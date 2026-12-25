import {randomUUID} from 'node:crypto';
import {neon} from '@neondatabase/serverless';
import {appendAuditLog, AUTH_AUDIT_ACTIONS, sanitizeAuditMetadata, type AuditLogWriteInput} from './audit.ts';
import type {SqlQueryExecutor} from './rate-limit.ts';

export const INITIAL_SUPER_ADMIN_KEY = 'initial_super_admin';
export const SUPER_ADMIN_ROLE_SLUG = 'super_admin';
export const ADMIN_DEPARTMENT_SLUG = 'administration';
export const INITIAL_ADMIN_EMPLOYEE_CODE = 'JNX-ADM-001';

export type BootstrapEnvironment = 'development' | 'staging' | 'production';

export interface BootstrapTokenRecord {
  readonly id: string;
  readonly tokenHash: string;
  readonly expiresAt: Date;
  readonly consumedAt: Date | null;
  readonly environment: BootstrapEnvironment;
  readonly isExpired?: boolean;
}

export interface AtomicAdminBootstrapInput {
  readonly tokenId: string;
  readonly tokenHash: string;
  readonly environment: BootstrapEnvironment;
  readonly email: string;
  readonly passwordHash: string;
  readonly firstName: string;
  readonly lastName: string;
  readonly jobTitle: string;
  readonly now: Date;
  readonly ipAddress: string;
  readonly employeeCode?: string;
}

export interface AtomicAdminBootstrapResult {
  readonly userId: string;
  readonly staffProfileId: string;
  readonly email: string;
  readonly roleSlug: 'super_admin';
  readonly completedAt: Date;
}

export class BootstrapConflictError extends Error {
  readonly code:
    | 'ALREADY_INITIALIZED'
    | 'TOKEN_INVALID_OR_CONSUMED'
    | 'DUPLICATE_EMAIL'
    | 'REQUIRED_SEED_MISSING';

  constructor(
    code:
      | 'ALREADY_INITIALIZED'
      | 'TOKEN_INVALID_OR_CONSUMED'
      | 'DUPLICATE_EMAIL'
      | 'REQUIRED_SEED_MISSING',
    message: string,
  ) {
    super(message);
    this.name = 'BootstrapConflictError';
    this.code = code;
  }
}

export interface BootstrapRepository {
  isSystemInitialized(): Promise<boolean>;
  findBootstrapTokenByHash(tokenHash: string): Promise<BootstrapTokenRecord | null>;
  findUserByNormalizedEmail(normalizedEmail: string): Promise<{readonly id: string; readonly isSynthetic: boolean} | null>;
  executeAtomicAdminBootstrap(input: AtomicAdminBootstrapInput): Promise<AtomicAdminBootstrapResult>;
  appendAuditLog(entry: AuditLogWriteInput): Promise<void>;
}

function toDate(value: unknown): Date | null {
  if (value === null || value === undefined) {
    return null;
  }
  const d = value instanceof Date ? value : new Date(String(value));
  return Number.isNaN(d.getTime()) ? null : d;
}

function toEnv(value: unknown): BootstrapEnvironment {
  if (value === 'staging' || value === 'production') {
    return value;
  }
  return 'development';
}

export function mapPgErrorToBootstrapError(err: unknown): BootstrapConflictError | null {
  if (!err || typeof err !== 'object') {
    return null;
  }
  const pgErr = err as {code?: unknown; constraint?: unknown; message?: unknown};
  const code = String(pgErr.code ?? '');
  const constraint = String(pgErr.constraint ?? '');
  const message = String(pgErr.message ?? '');

  if (code === '23505') {
    if (constraint === 'system_initialization_pkey' || message.includes('system_initialization')) {
      return new BootstrapConflictError(
        'ALREADY_INITIALIZED',
        'Initial administrator bootstrap has already been completed.',
      );
    }
    if (
      constraint === 'users_email_lower_uniq' ||
      constraint === 'users_email_unique' ||
      message.includes('users_email')
    ) {
      return new BootstrapConflictError('DUPLICATE_EMAIL', 'An account with this email already exists.');
    }
  }

  // Distinct runtime-only CAST assertions prevent collapsing unrelated failures into one code.
  if (message.includes('JNX_ERR_ALREADY_INITIALIZED')) {
    return new BootstrapConflictError(
      'ALREADY_INITIALIZED',
      'Initial administrator bootstrap has already been completed.',
    );
  }
  if (message.includes('JNX_ERR_TOKEN_INVALID_OR_CONSUMED')) {
    return new BootstrapConflictError(
      'TOKEN_INVALID_OR_CONSUMED',
      'Bootstrap token could not be consumed or has expired.',
    );
  }
  if (message.includes('JNX_ERR_MISSING_DEPARTMENT') || message.includes('JNX_ERR_MISSING_ROLE')) {
    return new BootstrapConflictError(
      'REQUIRED_SEED_MISSING',
      'Required hospital department or role seed record is missing.',
    );
  }

  // Defensive fallback for any legacy PostgreSQL division-by-zero assertion.
  if (code === '22012') {
    return new BootstrapConflictError(
      'TOKEN_INVALID_OR_CONSUMED',
      'Bootstrap precondition assertion failed.',
    );
  }

  return null;
}

/**
 * Parameterized Neon PostgreSQL repository for the one-time Super Administrator bootstrap.
 * Executes all state mutations in ONE atomic non-interactive `sql.transaction(...)` batch
 * using pure parameterized SQL and PostgreSQL PK/unique/assertion constraints (no PL/pgSQL
 * parameter interpolation).
 */
export function createPostgresBootstrapRepository(databaseUrl: string): BootstrapRepository {
  const trimmed = databaseUrl.trim();
  if (!trimmed) {
    throw new Error('DATABASE_URL is required to create the bootstrap repository.');
  }
  const sql = neon(trimmed);
  const executor: SqlQueryExecutor = {
    async query(text, values = []) {
      const rows = (await sql.query(text, [...values])) as ReadonlyArray<Record<string, unknown>>;
      return {rows};
    },
  };

  return {
    async isSystemInitialized(): Promise<boolean> {
      const {rows} = await executor.query(
        `
        SELECT (
          EXISTS (
            SELECT 1 FROM "public"."system_initialization"
            WHERE "key" = $1
          )
          OR EXISTS (
            SELECT 1
            FROM "public"."user_roles" ur
            INNER JOIN "public"."roles" r ON r."id" = ur."role_id"
            INNER JOIN "public"."users" u ON u."id" = ur."user_id"
            WHERE r."slug" = $2 AND u."is_synthetic" = false
          )
        ) AS "initialized";
        `,
        [INITIAL_SUPER_ADMIN_KEY, SUPER_ADMIN_ROLE_SLUG],
      );
      return Boolean(rows[0]?.['initialized']);
    },

    async findBootstrapTokenByHash(tokenHash: string): Promise<BootstrapTokenRecord | null> {
      const {rows} = await executor.query(
        `
        SELECT
          "id",
          "token_hash",
          "expires_at",
          "consumed_at",
          "environment",
          ("expires_at" <= now()) AS "is_expired"
        FROM "public"."admin_bootstrap_tokens"
        WHERE "token_hash" = $1
        LIMIT 1;
        `,
        [tokenHash],
      );
      if (rows.length === 0) {
        return null;
      }
      const row = rows[0];
      const expiresAt = toDate(row['expires_at']);
      if (!expiresAt) {
        return null;
      }
      return {
        id: String(row['id']),
        tokenHash: String(row['token_hash']),
        expiresAt,
        consumedAt: toDate(row['consumed_at']),
        environment: toEnv(row['environment']),
        isExpired: Boolean(row['is_expired']),
      };
    },

    async findUserByNormalizedEmail(normalizedEmail: string) {
      const {rows} = await executor.query(
        `SELECT "id", "is_synthetic" FROM "public"."users" WHERE lower("email") = $1 LIMIT 1;`,
        [normalizedEmail],
      );
      if (rows.length === 0) {
        return null;
      }
      return {
        id: String(rows[0]['id']),
        isSynthetic: Boolean(rows[0]['is_synthetic']),
      };
    },

    async executeAtomicAdminBootstrap(
      input: AtomicAdminBootstrapInput,
    ): Promise<AtomicAdminBootstrapResult> {
      const userId = randomUUID();
      const staffProfileId = randomUUID();
      const employeeCode = (input.employeeCode ?? INITIAL_ADMIN_EMPLOYEE_CODE).trim();
      const auditMeta = JSON.stringify(
        sanitizeAuditMetadata({
          roleSlug: SUPER_ADMIN_ROLE_SLUG,
          environment: input.environment,
          departmentSlug: ADMIN_DEPARTMENT_SLUG,
          bootstrapRecordId: input.tokenId,
          mfaEnrollmentRequired: true,
        }),
      );

      try {
        const results = (await sql.transaction((txn) => [
          // 1. Acquire singleton lock FIRST via PRIMARY KEY ('initial_super_admin').
          //    Concurrent requests across all server instances serialize here; only one can commit.
          txn.query(
            `
            INSERT INTO "public"."system_initialization" ("key", "completed_at", "completed_by_user_id", "environment")
            VALUES ($1, now(), NULL, $2);
            `,
            [INITIAL_SUPER_ADMIN_KEY, input.environment],
          ),
          // 2. Abort atomically with distinct error tag if any non-synthetic super_admin already exists.
          txn.query(
            `
            SELECT CAST(
              CASE WHEN EXISTS (
                SELECT 1
                FROM "public"."user_roles" ur
                INNER JOIN "public"."roles" r ON r."id" = ur."role_id"
                INNER JOIN "public"."users" u ON u."id" = ur."user_id"
                WHERE r."slug" = $1 AND u."is_synthetic" = false
              ) THEN 'JNX_ERR_ALREADY_INITIALIZED' ELSE '1' END
              AS integer
            ) AS "no_real_admin";
            `,
            [SUPER_ADMIN_ROLE_SLUG],
          ),
          // 3. Create the real, active, non-synthetic administrator account using PostgreSQL now().
          txn.query(
            `
            INSERT INTO "public"."users" (
              "id",
              "email",
              "password_hash",
              "is_active",
              "is_synthetic",
              "failed_login_attempts",
              "must_change_password",
              "password_changed_at",
              "mfa_enabled",
              "mfa_enrolled_at",
              "created_at",
              "updated_at"
            )
            VALUES ($1::uuid, $2, $3, true, false, 0, false, now(), false, NULL, now(), now());
            `,
            [userId, input.email, input.passwordHash],
          ),
          // 4. Atomically consume the single-use unexpired token using PostgreSQL now()
          //    to eliminate app-server clock skew and consumed_at >= created_at races.
          txn.query(
            `
            WITH consumed AS (
              UPDATE "public"."admin_bootstrap_tokens"
              SET "consumed_at" = now(),
                  "consumed_by_user_id" = $4::uuid
              WHERE "id" = $1::uuid
                AND "token_hash" = $2
                AND "environment" = $3
                AND "consumed_at" IS NULL
                AND "expires_at" > now()
              RETURNING "id"
            )
            SELECT CAST(
              CASE WHEN count(*) = 1 THEN '1' ELSE 'JNX_ERR_TOKEN_INVALID_OR_CONSUMED' END
              AS integer
            ) AS "token_consumed"
            FROM consumed;
            `,
            [input.tokenId, input.tokenHash, input.environment, userId],
          ),
          // 5. Create the associated administration staff profile and assert with distinct tag.
          txn.query(
            `
            WITH dept AS (
              SELECT "id" FROM "public"."departments" WHERE "slug" = $1 LIMIT 1
            )
            INSERT INTO "public"."staff_profiles" (
              "id",
              "user_id",
              "employee_code",
              "first_name",
              "last_name",
              "department_id",
              "job_title",
              "employment_status",
              "is_synthetic",
              "created_at",
              "updated_at"
            )
            SELECT $2::uuid, $3::uuid, $4, $5, $6, dept."id", $7, 'active', false, now(), now()
            FROM dept;
            `,
            [
              ADMIN_DEPARTMENT_SLUG,
              staffProfileId,
              userId,
              employeeCode,
              input.firstName,
              input.lastName,
              input.jobTitle,
            ],
          ),
          txn.query(
            `
            SELECT CAST(
              CASE WHEN EXISTS (
                SELECT 1 FROM "public"."staff_profiles" WHERE "id" = $1::uuid AND "user_id" = $2::uuid
              ) THEN '1' ELSE 'JNX_ERR_MISSING_DEPARTMENT' END
              AS integer
            ) AS "staff_created";
            `,
            [staffProfileId, userId],
          ),
          // 6. Assign the existing super_admin role via user_roles and assert with distinct tag.
          txn.query(
            `
            WITH admin_role AS (
              SELECT "id" FROM "public"."roles" WHERE "slug" = $1 LIMIT 1
            )
            INSERT INTO "public"."user_roles" ("user_id", "role_id", "assigned_by_user_id", "assigned_at")
            SELECT $2::uuid, admin_role."id", NULL, now()
            FROM admin_role;
            `,
            [SUPER_ADMIN_ROLE_SLUG, userId],
          ),
          txn.query(
            `
            SELECT CAST(
              CASE WHEN EXISTS (
                SELECT 1
                FROM "public"."user_roles" ur
                INNER JOIN "public"."roles" r ON r."id" = ur."role_id"
                WHERE ur."user_id" = $1::uuid AND r."slug" = $2
              ) THEN '1' ELSE 'JNX_ERR_MISSING_ROLE' END
              AS integer
            ) AS "role_assigned";
            `,
            [userId, SUPER_ADMIN_ROLE_SLUG],
          ),
          // 7. Link the completed initialization record to the newly created administrator.
          txn.query(
            `
            UPDATE "public"."system_initialization"
            SET "completed_by_user_id" = $1::uuid
            WHERE "key" = $2
            RETURNING "completed_at";
            `,
            [userId, INITIAL_SUPER_ADMIN_KEY],
          ),
          // 8. Append immutable success audit event inside the same transaction.
          txn.query(
            `
            INSERT INTO "public"."audit_logs" (
              "actor_user_id",
              "action",
              "entity_type",
              "entity_id",
              "metadata",
              "ip_address"
            )
            VALUES ($1::uuid, $2, 'system_initialization', $3, $4::jsonb, $5);
            `,
            [
              userId,
              AUTH_AUDIT_ACTIONS.BOOTSTRAP_SUCCEEDED,
              INITIAL_SUPER_ADMIN_KEY,
              auditMeta,
              input.ipAddress.slice(0, 64),
            ],
          ),
        ])) as unknown as ReadonlyArray<ReadonlyArray<Record<string, unknown>>>;

        const completedRow = results[8]?.[0];
        const completedAt = toDate(completedRow?.['completed_at']) ?? input.now;

        return {
          userId,
          staffProfileId,
          email: input.email,
          roleSlug: SUPER_ADMIN_ROLE_SLUG,
          completedAt,
        };
      } catch (err) {
        const mapped = mapPgErrorToBootstrapError(err);
        if (mapped) {
          throw mapped;
        }
        throw err;
      }
    },

    async appendAuditLog(entry: AuditLogWriteInput): Promise<void> {
      await appendAuditLog(executor, entry);
    },
  };
}
