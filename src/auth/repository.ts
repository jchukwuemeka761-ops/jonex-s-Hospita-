import {neon} from '@neondatabase/serverless';
import {appendAuditLog, type AuditLogWriteInput} from './audit.ts';
import type {SqlQueryExecutor} from './rate-limit.ts';

export type SessionAuthMethod = 'password' | 'password_totp' | 'recovery_code';

export interface AuthUserRecord {
  readonly id: string;
  readonly email: string;
  readonly passwordHash: string | null;
  readonly isActive: boolean;
  readonly isSynthetic: boolean;
  readonly failedLoginAttempts: number;
  readonly lockedUntil: Date | null;
  readonly lastLoginAt: Date | null;
  readonly mustChangePassword: boolean;
  readonly passwordChangedAt: Date | null;
  readonly mfaEnabled: boolean;
  readonly mfaEnrolledAt: Date | null;
  readonly firstName: string | null;
  readonly lastName: string | null;
  readonly jobTitle: string | null;
}

export interface AuthSessionRecord {
  readonly id: string;
  readonly userId: string;
  readonly expiresAt: Date;
  readonly revokedAt: Date | null;
  readonly ipAddress: string | null;
  readonly userAgent: string | null;
  readonly lastSeenAt: Date;
  readonly mfaVerifiedAt: Date | null;
  readonly authMethod: SessionAuthMethod;
  readonly createdAt: Date;
}

export interface AuthSessionWithUser {
  readonly session: AuthSessionRecord;
  readonly user: AuthUserRecord;
}

export interface RoleSummary {
  readonly slug: string;
  readonly name: string;
}

export interface CreateSessionInput {
  readonly userId: string;
  readonly tokenHash: string;
  readonly expiresAt: Date;
  readonly lastSeenAt: Date;
  readonly ipAddress: string | null;
  readonly userAgent: string | null;
  readonly authMethod: SessionAuthMethod;
}

export interface RevokeSessionResult {
  readonly id: string;
  readonly userId: string;
  readonly newlyRevoked: boolean;
}

export interface AuthRepository {
  readonly executor: SqlQueryExecutor;
  findUserByNormalizedEmail(normalizedEmail: string): Promise<AuthUserRecord | null>;
  recordSuccessfulLogin(userId: string, now: Date): Promise<void>;
  recordFailedLoginAttempt(userId: string, now: Date): Promise<void>;
  createSession(input: CreateSessionInput): Promise<AuthSessionRecord>;
  findSessionWithUserByTokenHash(tokenHash: string): Promise<AuthSessionWithUser | null>;
  touchSessionLastSeen(sessionId: string, now: Date): Promise<void>;
  revokeSessionById(sessionId: string, now: Date): Promise<RevokeSessionResult | null>;
  revokeSessionByTokenHash(tokenHash: string, now: Date): Promise<RevokeSessionResult | null>;
  getUserRolesAndPermissions(userId: string): Promise<{
    readonly roles: readonly RoleSummary[];
    readonly permissions: readonly string[];
  }>;
  userHasPermission(userId: string, permissionCode: string): Promise<boolean>;
  appendAuditLog(entry: AuditLogWriteInput): Promise<void>;
}

function toDate(value: unknown): Date | null {
  if (value === null || value === undefined) {
    return null;
  }
  const d = value instanceof Date ? value : new Date(String(value));
  return Number.isNaN(d.getTime()) ? null : d;
}

function toAuthMethod(value: unknown): SessionAuthMethod {
  if (value === 'password_totp' || value === 'recovery_code') {
    return value;
  }
  return 'password';
}

function mapUserRow(row: Record<string, unknown>): AuthUserRecord {
  return {
    id: String(row['user_id'] ?? row['id']),
    email: String(row['email']),
    passwordHash: row['password_hash'] === null || row['password_hash'] === undefined
      ? null
      : String(row['password_hash']),
    isActive: Boolean(row['is_active']),
    isSynthetic: Boolean(row['is_synthetic']),
    failedLoginAttempts: Number(row['failed_login_attempts'] ?? 0),
    lockedUntil: toDate(row['locked_until']),
    lastLoginAt: toDate(row['last_login_at']),
    mustChangePassword: Boolean(row['must_change_password']),
    passwordChangedAt: toDate(row['password_changed_at']),
    mfaEnabled: Boolean(row['mfa_enabled']),
    mfaEnrolledAt: toDate(row['mfa_enrolled_at']),
    firstName: row['first_name'] ? String(row['first_name']) : null,
    lastName: row['last_name'] ? String(row['last_name']) : null,
    jobTitle: row['job_title'] ? String(row['job_title']) : null,
  };
}

function mapSessionRow(row: Record<string, unknown>): AuthSessionRecord {
  const now = new Date();
  return {
    id: String(row['session_id'] ?? row['id']),
    userId: String(row['user_id']),
    expiresAt: toDate(row['expires_at']) ?? now,
    revokedAt: toDate(row['revoked_at']),
    ipAddress: row['ip_address'] ? String(row['ip_address']) : null,
    userAgent: row['user_agent'] ? String(row['user_agent']) : null,
    lastSeenAt: toDate(row['last_seen_at']) ?? now,
    mfaVerifiedAt: toDate(row['mfa_verified_at']),
    authMethod: toAuthMethod(row['auth_method']),
    createdAt: toDate(row['session_created_at'] ?? row['created_at']) ?? now,
  };
}

/**
 * Wraps the @neondatabase/serverless HTTP client in the shared SqlQueryExecutor contract.
 */
export function createNeonSqlExecutor(databaseUrl: string): SqlQueryExecutor {
  const trimmed = databaseUrl.trim();
  if (!trimmed) {
    throw new Error('DATABASE_URL is required to create the auth repository.');
  }
  const sql = neon(trimmed);
  return {
    async query(text, values = []) {
      const rows = (await sql.query(text, [...values])) as ReadonlyArray<Record<string, unknown>>;
      return {rows};
    },
  };
}

/**
 * Builds a parameterized PostgreSQL AuthRepository aligned with the exact Phase 1 + Phase 3A schema.
 */
export function createPostgresAuthRepository(executor: SqlQueryExecutor): AuthRepository {
  return {
    executor,

    async findUserByNormalizedEmail(normalizedEmail: string): Promise<AuthUserRecord | null> {
      const {rows} = await executor.query(
        `
        SELECT
          u."id",
          u."email",
          u."password_hash",
          u."is_active",
          u."is_synthetic",
          u."failed_login_attempts",
          u."locked_until",
          u."last_login_at",
          u."must_change_password",
          u."password_changed_at",
          u."mfa_enabled",
          u."mfa_enrolled_at",
          sp."first_name",
          sp."last_name",
          sp."job_title"
        FROM "public"."users" u
        LEFT JOIN "public"."staff_profiles" sp ON sp."user_id" = u."id"
        WHERE lower(u."email") = $1
        LIMIT 1;
        `,
        [normalizedEmail],
      );
      if (rows.length === 0) {
        return null;
      }
      return mapUserRow(rows[0]);
    },

    async recordSuccessfulLogin(userId: string, now: Date): Promise<void> {
      await executor.query(
        `
        UPDATE "public"."users"
        SET
          "last_login_at" = $2::timestamptz,
          "failed_login_attempts" = 0,
          "locked_until" = NULL,
          "updated_at" = $2::timestamptz
        WHERE "id" = $1;
        `,
        [userId, now.toISOString()],
      );
    },

    async recordFailedLoginAttempt(userId: string, now: Date): Promise<void> {
      await executor.query(
        `
        UPDATE "public"."users"
        SET
          "failed_login_attempts" = "failed_login_attempts" + 1,
          "updated_at" = $2::timestamptz
        WHERE "id" = $1;
        `,
        [userId, now.toISOString()],
      );
    },

    async createSession(input: CreateSessionInput): Promise<AuthSessionRecord> {
      const {rows} = await executor.query(
        `
        INSERT INTO "public"."sessions" (
          "user_id",
          "token_hash",
          "expires_at",
          "ip_address",
          "user_agent",
          "last_seen_at",
          "auth_method"
        )
        VALUES ($1, $2, $3::timestamptz, $4, $5, $6::timestamptz, $7)
        RETURNING
          "id",
          "user_id",
          "expires_at",
          "revoked_at",
          "ip_address",
          "user_agent",
          "last_seen_at",
          "mfa_verified_at",
          "auth_method",
          "created_at";
        `,
        [
          input.userId,
          input.tokenHash,
          input.expiresAt.toISOString(),
          input.ipAddress ? input.ipAddress.slice(0, 64) : null,
          input.userAgent ? input.userAgent.slice(0, 512) : null,
          input.lastSeenAt.toISOString(),
          input.authMethod,
        ],
      );
      return mapSessionRow(rows[0]);
    },

    async findSessionWithUserByTokenHash(tokenHash: string): Promise<AuthSessionWithUser | null> {
      const {rows} = await executor.query(
        `
        SELECT
          s."id" AS "session_id",
          s."user_id",
          s."expires_at",
          s."revoked_at",
          s."ip_address",
          s."user_agent",
          s."last_seen_at",
          s."mfa_verified_at",
          s."auth_method",
          s."created_at" AS "session_created_at",
          u."email",
          u."password_hash",
          u."is_active",
          u."is_synthetic",
          u."failed_login_attempts",
          u."locked_until",
          u."last_login_at",
          u."must_change_password",
          u."password_changed_at",
          u."mfa_enabled",
          u."mfa_enrolled_at",
          sp."first_name",
          sp."last_name",
          sp."job_title"
        FROM "public"."sessions" s
        INNER JOIN "public"."users" u ON u."id" = s."user_id"
        LEFT JOIN "public"."staff_profiles" sp ON sp."user_id" = u."id"
        WHERE s."token_hash" = $1
        LIMIT 1;
        `,
        [tokenHash],
      );
      if (rows.length === 0) {
        return null;
      }
      return {
        session: mapSessionRow(rows[0]),
        user: mapUserRow(rows[0]),
      };
    },

    async touchSessionLastSeen(sessionId: string, now: Date): Promise<void> {
      await executor.query(
        `
        UPDATE "public"."sessions"
        SET "last_seen_at" = $2::timestamptz
        WHERE "id" = $1 AND "revoked_at" IS NULL;
        `,
        [sessionId, now.toISOString()],
      );
    },

    async revokeSessionById(sessionId: string, now: Date): Promise<RevokeSessionResult | null> {
      const {rows} = await executor.query(
        `
        UPDATE "public"."sessions"
        SET "revoked_at" = COALESCE("revoked_at", $2::timestamptz)
        WHERE "id" = $1
        RETURNING "id", "user_id", ("revoked_at" = $2::timestamptz) AS "newly_revoked";
        `,
        [sessionId, now.toISOString()],
      );
      if (rows.length === 0) {
        return null;
      }
      return {
        id: String(rows[0]['id']),
        userId: String(rows[0]['user_id']),
        newlyRevoked: Boolean(rows[0]['newly_revoked']),
      };
    },

    async revokeSessionByTokenHash(tokenHash: string, now: Date): Promise<RevokeSessionResult | null> {
      const {rows} = await executor.query(
        `
        UPDATE "public"."sessions"
        SET "revoked_at" = COALESCE("revoked_at", $2::timestamptz)
        WHERE "token_hash" = $1
        RETURNING "id", "user_id", ("revoked_at" = $2::timestamptz) AS "newly_revoked";
        `,
        [tokenHash, now.toISOString()],
      );
      if (rows.length === 0) {
        return null;
      }
      return {
        id: String(rows[0]['id']),
        userId: String(rows[0]['user_id']),
        newlyRevoked: Boolean(rows[0]['newly_revoked']),
      };
    },

    async getUserRolesAndPermissions(userId: string): Promise<{
      readonly roles: readonly RoleSummary[];
      readonly permissions: readonly string[];
    }> {
      const rolesResult = await executor.query(
        `
        SELECT DISTINCT r."slug", r."name"
        FROM "public"."user_roles" ur
        INNER JOIN "public"."roles" r ON r."id" = ur."role_id"
        WHERE ur."user_id" = $1
        ORDER BY r."slug" ASC;
        `,
        [userId],
      );
      const permissionsResult = await executor.query(
        `
        SELECT DISTINCT p."code"
        FROM "public"."user_roles" ur
        INNER JOIN "public"."roles" r ON r."id" = ur."role_id"
        INNER JOIN "public"."role_permissions" rp ON rp."role_id" = r."id"
        INNER JOIN "public"."permissions" p ON p."id" = rp."permission_id"
        WHERE ur."user_id" = $1
        ORDER BY p."code" ASC;
        `,
        [userId],
      );
      return {
        roles: rolesResult.rows.map((r) => ({
          slug: String(r['slug']),
          name: String(r['name']),
        })),
        permissions: permissionsResult.rows.map((r) => String(r['code'])),
      };
    },

    async userHasPermission(userId: string, permissionCode: string): Promise<boolean> {
      const code = permissionCode.trim();
      if (!code) {
        return false;
      }
      const {rows} = await executor.query(
        `
        SELECT EXISTS (
          SELECT 1
          FROM "public"."user_roles" ur
          INNER JOIN "public"."roles" r ON r."id" = ur."role_id"
          INNER JOIN "public"."role_permissions" rp ON rp."role_id" = r."id"
          INNER JOIN "public"."permissions" p ON p."id" = rp."permission_id"
          WHERE ur."user_id" = $1 AND p."code" = $2
        ) AS "allowed";
        `,
        [userId, code],
      );
      return Boolean(rows[0]?.['allowed']);
    },

    async appendAuditLog(entry: AuditLogWriteInput): Promise<void> {
      await appendAuditLog(executor, entry);
    },
  };
}
