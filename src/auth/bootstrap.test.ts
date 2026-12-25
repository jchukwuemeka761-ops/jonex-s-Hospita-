import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import type {AddressInfo} from 'node:net';
import test from 'node:test';
import express from 'express';
import {inspectDatabaseUrl} from '../db/target-guard.ts';
import {AUTH_AUDIT_ACTIONS, type AuditLogWriteInput} from './audit.ts';
import {
  ATOMIC_BOOTSTRAP_RATE_LIMIT_UPSERT_SQL,
  BOOTSTRAP_RATE_LIMIT_POLICIES,
  computeBootstrapBucketKey,
  createPostgresBootstrapRateLimiter,
  PRUNE_EXPIRED_BOOTSTRAP_RATE_LIMITS_SQL,
  pruneExpiredBootstrapRateLimits,
} from './bootstrap-rate-limit.ts';
import {
  BootstrapConflictError,
  INITIAL_ADMIN_EMPLOYEE_CODE,
  INITIAL_SUPER_ADMIN_KEY,
  mapPgErrorToBootstrapError,
  SUPER_ADMIN_ROLE_SLUG,
  type AtomicAdminBootstrapInput,
  type AtomicAdminBootstrapResult,
  type BootstrapEnvironment,
  type BootstrapRepository,
  type BootstrapTokenRecord,
} from './bootstrap-repository.ts';
import {
  assertStrictBootstrapDevelopmentEnvironment,
  BOOTSTRAP_DEV_ONLY_MESSAGE,
  executeAdminBootstrap,
  GENERIC_BOOTSTRAP_DENIED_MESSAGE,
  validateBootstrapEmail,
  type BootstrapServiceDeps,
  type BootstrapTargetEnv,
} from './bootstrap-service.ts';
import {PREAUTH_CSRF_COOKIE_NAME, PROD_SESSION_COOKIE_NAME} from './cookies.ts';
import {CSRF_HEADER_NAME, derivePreAuthCsrfToken, deriveSessionCsrfToken} from './csrf.ts';
import {
  createAuthRouter,
  isMfaRestrictedAdminSession,
  requireAuthenticatedUser,
  requirePermission,
  type AuthenticatedRequest,
} from './middleware.ts';
import {
  SYNTHETIC_LOCKED_PASSWORD_SENTINEL,
  validatePasswordPolicy,
  verifyPassword,
} from './password.ts';
import type {SqlQueryExecutor} from './rate-limit.ts';
import type {
  AuthRepository,
  AuthSessionRecord,
  AuthUserRecord,
  RoleSummary,
  SessionAuthMethod,
} from './repository.ts';
import type {AuthServiceDeps} from './service.ts';
import {generateOpaqueToken, hashToken} from './tokens.ts';

const TEST_SECRET = 'phase3c3-bootstrap-hardening-test-secret-at-least-32-chars!!';
const TEST_ORIGIN = 'https://portal.jonexhospital.ng';
const TEST_ADMIN_EMAIL = 'medical.director@jonexhospital.ng';
const TEST_STRONG_PASSWORD = 'Cedar-Clinic-Stethoscope-928!';

// Synthetic non-routable Neon-shaped URL used strictly with mocked SQL executors/repositories.
const MOCK_DEV_DB_URL =
  'postgresql://mockuser:mockpass@ep-mock-dev-01.eu-west-2.aws.neon.tech/neondb?sslmode=require';
const MOCK_DEV_INFO = inspectDatabaseUrl(MOCK_DEV_DB_URL);

function createValidTargetEnv(overrides: Partial<BootstrapTargetEnv> = {}): BootstrapTargetEnv {
  return {
    databaseUrl: MOCK_DEV_DB_URL,
    appEnv: 'development',
    nodeEnv: 'development',
    expectedDevDbName: 'neondb',
    expectedDevFingerprint: MOCK_DEV_INFO.endpointFingerprint,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Mocked PostgreSQL bootstrap_rate_limits executor simulating row-level locks,
// CHECK constraints, and controllable PostgreSQL now() across restarts/instances.
// ---------------------------------------------------------------------------
interface MockBootstrapRateLimitRow {
  bucketKey: string;
  scope: 'bootstrap_ip' | 'bootstrap_token';
  attemptCount: number;
  windowStartedAt: Date;
  blockedUntil: Date | null;
  updatedAt: Date;
}

function createMockRateLimitStore(initialNow = new Date('2026-12-25T12:00:00.000Z')) {
  let dbClock = new Date(initialNow.getTime());
  const rows = new Map<string, MockBootstrapRateLimitRow>();
  let queryCount = 0;
  let txChain = Promise.resolve();

  const advanceMs = (ms: number) => {
    dbClock = new Date(dbClock.getTime() + ms);
  };

  const getNow = () => new Date(dbClock.getTime());

  const createExecutor = (): SqlQueryExecutor => ({
    async query(text, values = []) {
      const execute = async () => {
        queryCount += 1;
        if (text === ATOMIC_BOOTSTRAP_RATE_LIMIT_UPSERT_SQL) {
          const bucketKey = String(values[0]);
          const scope = String(values[1]) as 'bootstrap_ip' | 'bootstrap_token';
          const windowMs = Number(values[2]);
          const maxAttempts = Number(values[3]);
          const blockDurationMs = Number(values[4]);

          // Enforce exact database CHECK constraints from migration 0003.
          if (!/^[0-9a-f]{64}$/.test(bucketKey)) {
            throw Object.assign(
              new Error('violates check constraint "bootstrap_rate_limits_key_format_check"'),
              {code: '23514', constraint: 'bootstrap_rate_limits_key_format_check'},
            );
          }
          if (scope !== 'bootstrap_ip' && scope !== 'bootstrap_token') {
            throw Object.assign(
              new Error('violates check constraint "bootstrap_rate_limits_scope_check"'),
              {code: '23514', constraint: 'bootstrap_rate_limits_scope_check'},
            );
          }

          const now = getNow();
          const existing = rows.get(bucketKey);

          let nextRow: MockBootstrapRateLimitRow;
          if (!existing) {
            nextRow = {
              bucketKey,
              scope,
              attemptCount: 1,
              windowStartedAt: now,
              blockedUntil: null,
              updatedAt: now,
            };
          } else if (existing.blockedUntil && existing.blockedUntil.getTime() > now.getTime()) {
            nextRow = {...existing, updatedAt: now};
          } else if (
            (existing.blockedUntil && existing.blockedUntil.getTime() <= now.getTime()) ||
            existing.windowStartedAt.getTime() + windowMs <= now.getTime()
          ) {
            nextRow = {
              bucketKey,
              scope,
              attemptCount: 1,
              windowStartedAt: now,
              blockedUntil: null,
              updatedAt: now,
            };
          } else {
            const nextCount = existing.attemptCount + 1;
            const blockedUntil =
              nextCount > maxAttempts ? new Date(now.getTime() + blockDurationMs) : null;
            nextRow = {
              bucketKey,
              scope,
              attemptCount: nextCount,
              windowStartedAt: existing.windowStartedAt,
              blockedUntil,
              updatedAt: now,
            };
          }

          rows.set(bucketKey, nextRow);
          return {
            rows: [
              {
                attempt_count: nextRow.attemptCount,
                window_started_at: nextRow.windowStartedAt.toISOString(),
                blocked_until: nextRow.blockedUntil ? nextRow.blockedUntil.toISOString() : null,
                db_now: now.toISOString(),
              },
            ],
          };
        }

        if (text === PRUNE_EXPIRED_BOOTSTRAP_RATE_LIMITS_SQL) {
          const retentionMs = Number(values[0]);
          const maxWindowMs = Number(values[1]);
          const cutoff = getNow().getTime() - retentionMs;
          let deleted = 0;
          for (const [key, row] of rows.entries()) {
            const isExpiredBlock =
              row.blockedUntil !== null && row.blockedUntil.getTime() < cutoff;
            const isExpiredWindow =
              row.blockedUntil === null && row.windowStartedAt.getTime() + maxWindowMs < cutoff;
            if (isExpiredBlock || isExpiredWindow) {
              rows.delete(key);
              deleted += 1;
            }
          }
          return {rows: [{deleted_count: deleted}]};
        }

        throw new Error(`Unexpected SQL in mock rate-limit executor: ${text.slice(0, 60)}`);
      };

      // Serialize execution to emulate PostgreSQL row-level conflict locking.
      const next = txChain.then(execute, execute);
      txChain = next.then(
        () => undefined,
        () => undefined,
      );
      return next;
    },
  });

  return {
    rows,
    advanceMs,
    getNow,
    getQueryCount: () => queryCount,
    createExecutor,
  };
}

// ---------------------------------------------------------------------------
// Mocked BootstrapRepository with atomic snapshot/rollback & serialization
// ---------------------------------------------------------------------------
interface MockUserRow {
  id: string;
  email: string;
  passwordHash: string;
  isActive: boolean;
  isSynthetic: boolean;
  mustChangePassword: boolean;
  passwordChangedAt: Date | null;
  mfaEnabled: boolean;
  mfaEnrolledAt: Date | null;
  failedLoginAttempts: number;
  lockedUntil: Date | null;
}

interface MockStaffProfileRow {
  id: string;
  userId: string;
  employeeCode: string;
  firstName: string;
  lastName: string;
  departmentSlug: string;
  jobTitle: string;
  employmentStatus: string;
  isSynthetic: boolean;
}

interface MockBootstrapDbState {
  systemInitialization: {
    key: string;
    completedAt: Date;
    completedByUserId: string | null;
    environment: BootstrapEnvironment;
  } | null;
  tokens: Map<
    string,
    {
      id: string;
      tokenHash: string;
      expiresAt: Date;
      consumedAt: Date | null;
      consumedByUserId: string | null;
      environment: BootstrapEnvironment;
    }
  >;
  users: Map<string, MockUserRow>;
  staffProfiles: Map<string, MockStaffProfileRow>;
  userRoles: Array<{userId: string; roleSlug: string; assignedAt: Date}>;
  auditLogs: AuditLogWriteInput[];
  failStep?: 'user_roles' | 'system_initialization_link';
  txDelayMs?: number;
  dbCalls: number;
}

function createSyntheticLockedAdmin(): MockUserRow {
  return {
    id: '00000000-0000-4000-8000-000000000001',
    email: 'demo.admin@synthetic.example.invalid',
    passwordHash: SYNTHETIC_LOCKED_PASSWORD_SENTINEL,
    isActive: false,
    isSynthetic: true,
    mustChangePassword: true,
    passwordChangedAt: null,
    mfaEnabled: false,
    mfaEnrolledAt: null,
    failedLoginAttempts: 0,
    lockedUntil: null,
  };
}

function seedToken(
  state: MockBootstrapDbState,
  overrides: Partial<{
    rawToken: string;
    expiresAt: Date;
    consumedAt: Date | null;
    environment: BootstrapEnvironment;
  }> = {},
): {rawToken: string; tokenId: string; tokenHash: string} {
  const rawToken = overrides.rawToken ?? generateOpaqueToken(32).rawToken;
  const tokenId = randomUUID();
  const tokenHash = hashToken(rawToken);
  state.tokens.set(tokenId, {
    id: tokenId,
    tokenHash,
    expiresAt: overrides.expiresAt ?? new Date('2026-12-26T00:00:00.000Z'),
    consumedAt: overrides.consumedAt ?? null,
    consumedByUserId: null,
    environment: overrides.environment ?? 'development',
  });
  return {rawToken, tokenId, tokenHash};
}

function createMockBootstrapRepository(options: {
  includeSyntheticAdmin?: boolean;
  initialRealAdmin?: boolean;
  failStep?: 'user_roles' | 'system_initialization_link';
  txDelayMs?: number;
  dbNow?: () => Date;
} = {}): {repo: BootstrapRepository; state: MockBootstrapDbState} {
  const dbNow = options.dbNow ?? (() => new Date('2026-12-25T12:00:00.000Z'));
  const state: MockBootstrapDbState = {
    systemInitialization: null,
    tokens: new Map(),
    users: new Map(),
    staffProfiles: new Map(),
    userRoles: [],
    auditLogs: [],
    failStep: options.failStep,
    txDelayMs: options.txDelayMs,
    dbCalls: 0,
  };

  if (options.includeSyntheticAdmin) {
    const synthetic = createSyntheticLockedAdmin();
    state.users.set(synthetic.id, synthetic);
    state.userRoles.push({
      userId: synthetic.id,
      roleSlug: SUPER_ADMIN_ROLE_SLUG,
      assignedAt: new Date('2026-12-01T00:00:00.000Z'),
    });
  }

  if (options.initialRealAdmin) {
    const realId = '11111111-1111-4000-8000-000000000001';
    state.users.set(realId, {
      id: realId,
      email: 'existing.director@jonexhospital.ng',
      passwordHash: 'scrypt$v1$existing',
      isActive: true,
      isSynthetic: false,
      mustChangePassword: false,
      passwordChangedAt: new Date('2026-12-10T00:00:00.000Z'),
      mfaEnabled: true,
      mfaEnrolledAt: new Date('2026-12-10T00:05:00.000Z'),
      failedLoginAttempts: 0,
      lockedUntil: null,
    });
    state.userRoles.push({
      userId: realId,
      roleSlug: SUPER_ADMIN_ROLE_SLUG,
      assignedAt: new Date('2026-12-10T00:00:00.000Z'),
    });
  }

  let txChain = Promise.resolve();

  const hasNonSyntheticSuperAdmin = (): boolean =>
    state.userRoles.some((ur) => {
      if (ur.roleSlug !== SUPER_ADMIN_ROLE_SLUG) return false;
      const user = state.users.get(ur.userId);
      return Boolean(user && !user.isSynthetic);
    });

  const repo: BootstrapRepository = {
    async isSystemInitialized(): Promise<boolean> {
      state.dbCalls += 1;
      return state.systemInitialization !== null || hasNonSyntheticSuperAdmin();
    },

    async findBootstrapTokenByHash(tokenHash: string): Promise<BootstrapTokenRecord | null> {
      state.dbCalls += 1;
      for (const token of state.tokens.values()) {
        if (token.tokenHash === tokenHash) {
          return {
            id: token.id,
            tokenHash: token.tokenHash,
            expiresAt: token.expiresAt,
            consumedAt: token.consumedAt,
            environment: token.environment,
            isExpired: token.expiresAt.getTime() <= dbNow().getTime(),
          };
        }
      }
      return null;
    },

    async findUserByNormalizedEmail(normalizedEmail: string) {
      state.dbCalls += 1;
      for (const user of state.users.values()) {
        if (user.email.toLowerCase() === normalizedEmail) {
          return {id: user.id, isSynthetic: user.isSynthetic};
        }
      }
      return null;
    },

    async executeAtomicAdminBootstrap(
      input: AtomicAdminBootstrapInput,
    ): Promise<AtomicAdminBootstrapResult> {
      const runTx = async (): Promise<AtomicAdminBootstrapResult> => {
        state.dbCalls += 1;
        if (state.txDelayMs) {
          await new Promise((resolve) => setTimeout(resolve, state.txDelayMs));
        }

        const snapshot = {
          systemInitialization: state.systemInitialization
            ? {...state.systemInitialization}
            : null,
          tokens: new Map([...state.tokens.entries()].map(([k, v]) => [k, {...v}])),
          users: new Map([...state.users.entries()].map(([k, v]) => [k, {...v}])),
          staffProfiles: new Map([...state.staffProfiles.entries()].map(([k, v]) => [k, {...v}])),
          userRoles: state.userRoles.map((r) => ({...r})),
          auditLogs: [...state.auditLogs],
        };

        const rollback = () => {
          state.systemInitialization = snapshot.systemInitialization;
          state.tokens = snapshot.tokens;
          state.users = snapshot.users;
          state.staffProfiles = snapshot.staffProfiles;
          state.userRoles = snapshot.userRoles;
          state.auditLogs = snapshot.auditLogs;
        };

        try {
          const txNow = dbNow();

          // 1. Singleton lock FIRST (mirrors system_initialization PK).
          if (state.systemInitialization !== null) {
            throw new BootstrapConflictError(
              'ALREADY_INITIALIZED',
              'Initial administrator bootstrap has already been completed.',
            );
          }
          state.systemInitialization = {
            key: INITIAL_SUPER_ADMIN_KEY,
            completedAt: txNow,
            completedByUserId: null,
            environment: input.environment,
          };

          // 2. Abort if non-synthetic super_admin already exists.
          if (hasNonSyntheticSuperAdmin()) {
            throw new BootstrapConflictError(
              'ALREADY_INITIALIZED',
              'Initial administrator bootstrap has already been completed.',
            );
          }

          // 3. Enforce case-insensitive email uniqueness.
          const normalized = input.email.toLowerCase();
          for (const existing of state.users.values()) {
            if (existing.email.toLowerCase() === normalized) {
              throw new BootstrapConflictError(
                'DUPLICATE_EMAIL',
                'An account with this email already exists.',
              );
            }
          }
          const userId = randomUUID();
          state.users.set(userId, {
            id: userId,
            email: normalized,
            passwordHash: input.passwordHash,
            isActive: true,
            isSynthetic: false,
            mustChangePassword: false,
            passwordChangedAt: txNow,
            mfaEnabled: false,
            mfaEnrolledAt: null,
            failedLoginAttempts: 0,
            lockedUntil: null,
          });

          // 4. Consume unexpired single-use token using DB now().
          const token = state.tokens.get(input.tokenId);
          if (
            !token ||
            token.tokenHash !== input.tokenHash ||
            token.environment !== input.environment ||
            token.consumedAt !== null ||
            token.expiresAt.getTime() <= txNow.getTime()
          ) {
            throw new BootstrapConflictError(
              'TOKEN_INVALID_OR_CONSUMED',
              'Bootstrap token could not be consumed or has expired.',
            );
          }
          token.consumedAt = txNow;
          token.consumedByUserId = userId;

          // 5. Create staff profile.
          const staffProfileId = randomUUID();
          state.staffProfiles.set(staffProfileId, {
            id: staffProfileId,
            userId,
            employeeCode: input.employeeCode ?? INITIAL_ADMIN_EMPLOYEE_CODE,
            firstName: input.firstName,
            lastName: input.lastName,
            departmentSlug: 'administration',
            jobTitle: input.jobTitle,
            employmentStatus: 'active',
            isSynthetic: false,
          });

          // 6. Assign super_admin role.
          if (state.failStep === 'user_roles') {
            throw new Error('Simulated PostgreSQL failure during user_roles insert');
          }
          state.userRoles.push({
            userId,
            roleSlug: SUPER_ADMIN_ROLE_SLUG,
            assignedAt: txNow,
          });

          // 7. Link completed initialization row.
          if (state.failStep === 'system_initialization_link') {
            throw new Error('Simulated PostgreSQL failure during system_initialization update');
          }
          state.systemInitialization.completedByUserId = userId;

          // 8. Append audit record inside transaction.
          state.auditLogs.push({
            actorUserId: userId,
            action: AUTH_AUDIT_ACTIONS.BOOTSTRAP_SUCCEEDED,
            entityType: 'system_initialization',
            entityId: INITIAL_SUPER_ADMIN_KEY,
            metadata: {
              roleSlug: SUPER_ADMIN_ROLE_SLUG,
              environment: input.environment,
              departmentSlug: 'administration',
              bootstrapRecordId: input.tokenId,
              mfaEnrollmentRequired: true,
            },
            ipAddress: input.ipAddress,
          });

          return {
            userId,
            staffProfileId,
            email: normalized,
            roleSlug: SUPER_ADMIN_ROLE_SLUG,
            completedAt: txNow,
          };
        } catch (err) {
          rollback();
          throw err;
        }
      };

      const next = txChain.then(runTx, runTx);
      txChain = next.then(
        () => undefined,
        () => undefined,
      );
      return next;
    },

    async appendAuditLog(entry: AuditLogWriteInput): Promise<void> {
      state.dbCalls += 1;
      state.auditLogs.push(entry);
    },
  };

  return {repo, state};
}

function createDeps(
  repo: BootstrapRepository,
  rateLimitStore = createMockRateLimitStore(),
  overrides: Partial<BootstrapServiceDeps> = {},
): BootstrapServiceDeps {
  return {
    repo,
    rateLimiter: createPostgresBootstrapRateLimiter(rateLimitStore.createExecutor()),
    sessionSecret: TEST_SECRET,
    appOriginEnv: TEST_ORIGIN,
    targetEnv: createValidTargetEnv(),
    now: rateLimitStore.getNow,
    ...overrides,
  };
}

function createMockAuthDeps(options: {
  mfaEnabled: boolean;
  authMethod: SessionAuthMethod;
  roles: RoleSummary[];
  permissions: string[];
}): {deps: AuthServiceDeps; rawSessionToken: string; sessionId: string; auditLogs: AuditLogWriteInput[]} {
  const userId = '22222222-2222-4000-8000-000000000001';
  const sessionId = '33333333-3333-4000-8000-000000000001';
  const rawSessionToken = generateOpaqueToken(32).rawToken;
  const now = new Date();
  const auditLogs: AuditLogWriteInput[] = [];

  const user: AuthUserRecord = {
    id: userId,
    email: TEST_ADMIN_EMAIL,
    passwordHash: 'scrypt$v1$placeholder',
    isActive: true,
    isSynthetic: false,
    failedLoginAttempts: 0,
    lockedUntil: null,
    lastLoginAt: now,
    mustChangePassword: false,
    passwordChangedAt: now,
    mfaEnabled: options.mfaEnabled,
    mfaEnrolledAt: options.mfaEnabled ? now : null,
    firstName: 'Adaeze',
    lastName: 'Okonkwo',
    jobTitle: 'Medical Director',
  };

  let session: AuthSessionRecord = {
    id: sessionId,
    userId,
    expiresAt: new Date(now.getTime() + 12 * 60 * 60 * 1000),
    revokedAt: null,
    ipAddress: '127.0.0.1',
    userAgent: 'TestAgent/1.0',
    lastSeenAt: now,
    mfaVerifiedAt: options.authMethod === 'password' ? null : now,
    authMethod: options.authMethod,
    createdAt: now,
  };

  const repo: AuthRepository = {
    executor: {
      async query() {
        return {rows: []};
      },
    },
    async findUserByNormalizedEmail() {
      return null;
    },
    async recordFailedLoginAttempt() {},
    async recordSuccessfulLogin() {},
    async createSession() {
      return session;
    },
    async findSessionWithUserByTokenHash(tokenHash) {
      if (tokenHash !== hashToken(rawSessionToken)) return null;
      return {session, user};
    },
    async touchSessionLastSeen(id, lastSeenAt) {
      if (id === session.id) session = {...session, lastSeenAt};
    },
    async revokeSessionById(id) {
      if (id !== session.id) return null;
      const newlyRevoked = session.revokedAt === null;
      session = {...session, revokedAt: new Date()};
      return {id: session.id, userId: session.userId, newlyRevoked};
    },
    async revokeSessionByTokenHash(tokenHash) {
      if (tokenHash !== hashToken(rawSessionToken)) return null;
      const newlyRevoked = session.revokedAt === null;
      session = {...session, revokedAt: new Date()};
      return {id: session.id, userId: session.userId, newlyRevoked};
    },
    async getUserRolesAndPermissions() {
      return {roles: options.roles, permissions: options.permissions};
    },
    async userHasPermission(_uid, perm) {
      return options.permissions.includes(perm);
    },
    async appendAuditLog(entry) {
      auditLogs.push(entry);
    },
  };

  return {
    deps: {repo, config: {sessionSecret: TEST_SECRET, appOriginEnv: TEST_ORIGIN}},
    rawSessionToken,
    sessionId,
    auditLogs,
  };
}

async function startTestServer(app: express.Express): Promise<{
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', () => resolve()));
  const address = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

function buildPreAuthCsrfCookieAndHeader(): {cookie: string; header: string} {
  const nonce = generateOpaqueToken(16).rawToken;
  return {
    cookie: `${PREAUTH_CSRF_COOKIE_NAME}=${nonce}`,
    header: derivePreAuthCsrfToken(nonce, TEST_SECRET),
  };
}

// ---------------------------------------------------------------------------
// 1. Valid bootstrap flow + IP bucket retained + no secrets leaked
// ---------------------------------------------------------------------------
test('1. valid bootstrap succeeds atomically, stores bootstrapRecordId, preserves IP bucket, and leaks no secrets', async () => {
  const rlStore = createMockRateLimitStore();
  const {repo, state} = createMockBootstrapRepository({includeSyntheticAdmin: true, dbNow: rlStore.getNow});
  const {rawToken, tokenId} = seedToken(state);
  const deps = createDeps(repo, rlStore);

  const result = await executeAdminBootstrap(deps, {
    bootstrapToken: rawToken,
    email: '  Medical.Director@JonexHospital.ng  ',
    password: TEST_STRONG_PASSWORD,
    firstName: 'Adaeze',
    lastName: 'Okonkwo',
    jobTitle: 'Chief Medical Director',
    ipAddress: '198.51.100.10',
  });

  assert.equal(result.ok, true);
  assert.equal(result.status, 201);
  assert.equal(result.body.user.email, TEST_ADMIN_EMAIL);
  assert.equal(result.body.user.role, 'super_admin');
  assert.equal(result.body.user.mustChangePassword, false);
  assert.equal(result.body.user.mfaEnabled, false);
  assert.equal(result.body.mfaEnrollmentRequired, true);

  // Response must never contain raw token, password, or hash.
  const serialized = JSON.stringify(result.body);
  assert.equal(serialized.includes(rawToken), false);
  assert.equal(serialized.includes(TEST_STRONG_PASSWORD), false);
  assert.equal(serialized.includes('scrypt'), false);

  // IP throttling bucket MUST remain persisted after successful bootstrap.
  const ipKey = computeBootstrapBucketKey('bootstrap_ip', '198.51.100.10', TEST_SECRET);
  assert.equal(rlStore.rows.get(ipKey)?.attemptCount, 1);

  // Audit log stores non-secret bootstrapRecordId and zero secrets.
  const audit = state.auditLogs.find((a) => a.action === AUTH_AUDIT_ACTIONS.BOOTSTRAP_SUCCEEDED);
  assert.ok(audit);
  assert.equal(audit.metadata?.['bootstrapRecordId'], tokenId);
  assert.equal(JSON.stringify(audit).includes(rawToken), false);
  assert.equal(JSON.stringify(audit).includes(TEST_STRONG_PASSWORD), false);

  // Verify scrypt hash and synthetic admin preservation.
  const createdUser = state.users.get(result.body.user.id);
  assert.ok(createdUser);
  assert.ok(await verifyPassword(TEST_STRONG_PASSWORD, createdUser.passwordHash));
  const synthetic = state.users.get('00000000-0000-4000-8000-000000000001');
  assert.equal(synthetic?.isActive, false);
  assert.equal(synthetic?.passwordHash, SYNTHETIC_LOCKED_PASSWORD_SENTINEL);
});

// ---------------------------------------------------------------------------
// 2. Persistent rate limiting across simulated restarts & multiple instances
// ---------------------------------------------------------------------------
test('2. persistent PostgreSQL bootstrap rate limiter survives simulated restarts and shares state across instances', async () => {
  const rlStore = createMockRateLimitStore();
  const instanceA = createPostgresBootstrapRateLimiter(rlStore.createExecutor());
  const tokenFp = hashToken('token-alpha-fingerprint');

  // Instance A records 4 attempts, then "restarts" (discarded).
  for (let i = 0; i < 4; i++) {
    const r = await instanceA.consume('203.0.113.10', tokenFp, TEST_SECRET);
    assert.equal(r.allowed, true);
  }

  // Instance B starts fresh against the same persistent store.
  const instanceB = createPostgresBootstrapRateLimiter(rlStore.createExecutor());
  const fifth = await instanceB.consume('203.0.113.10', tokenFp, TEST_SECRET);
  assert.equal(fifth.allowed, true);

  // 6th attempt from Instance B triggers 30-minute block.
  const sixth = await instanceB.consume('203.0.113.10', tokenFp, TEST_SECRET);
  assert.equal(sixth.allowed, false);
  assert.deepEqual(sixth.blockedScopes, ['bootstrap_ip']);
  assert.equal(sixth.retryAfterSeconds, 1800);

  // Instance C (another simulated restart/node) is immediately blocked.
  const instanceC = createPostgresBootstrapRateLimiter(rlStore.createExecutor());
  const seventh = await instanceC.consume('203.0.113.10', tokenFp, TEST_SECRET);
  assert.equal(seventh.allowed, false);
  assert.deepEqual(seventh.blockedScopes, ['bootstrap_ip']);
  assert.ok(seventh.retryAfterSeconds > 0);

  // Verify database keys are strictly 64-char HMAC-SHA256 digests (no raw IP or raw token).
  for (const key of rlStore.rows.keys()) {
    assert.match(key, /^[0-9a-f]{64}$/);
    assert.equal(key.includes('203.0.113.10'), false);
    assert.equal(key.includes(tokenFp), false);
  }
});

// ---------------------------------------------------------------------------
// 3. IP-first rate limiting preserves token bucket when IP is blocked
// ---------------------------------------------------------------------------
test('3. IP-first rate limiting blocks attacking IP without consuming a legitimate token bucket', async () => {
  const rlStore = createMockRateLimitStore();
  const limiter = createPostgresBootstrapRateLimiter(rlStore.createExecutor());
  const attackerTokenFp = hashToken('attacker-garbage-token');
  const legitimateTokenFp = hashToken('legitimate-owner-token');

  // Exhaust IP limit with garbage token (6 attempts -> IP blocked on 6th).
  for (let i = 0; i < 6; i++) {
    await limiter.consume('203.0.113.20', attackerTokenFp, TEST_SECRET);
  }

  // Now the blocked IP tries the legitimate token — must NOT burn the legitimate token bucket.
  const blockedAttempt = await limiter.consume('203.0.113.20', legitimateTokenFp, TEST_SECRET);
  assert.equal(blockedAttempt.allowed, false);
  assert.deepEqual(blockedAttempt.blockedScopes, ['bootstrap_ip']);

  const legitimateTokenKey = computeBootstrapBucketKey(
    'bootstrap_token',
    legitimateTokenFp,
    TEST_SECRET,
  );
  assert.equal(
    rlStore.rows.has(legitimateTokenKey),
    false,
    'Blocked IP must NEVER increment or burn the bootstrap_token bucket',
  );

  // Owner from a different IP can still use the legitimate token cleanly.
  const ownerAttempt = await limiter.consume('198.51.100.77', legitimateTokenFp, TEST_SECRET);
  assert.equal(ownerAttempt.allowed, true);
  assert.equal(rlStore.rows.get(legitimateTokenKey)?.attemptCount, 1);
});

// ---------------------------------------------------------------------------
// 4. Concurrent rate-limit requests (atomic, no lost updates)
// ---------------------------------------------------------------------------
test('4. concurrent rate-limit requests serialize atomically with exact 5-attempt cap', async () => {
  const rlStore = createMockRateLimitStore();
  const limiter = createPostgresBootstrapRateLimiter(rlStore.createExecutor());
  const tokenFp = hashToken('concurrent-token-fp');

  const results = await Promise.all(
    Array.from({length: 8}, () => limiter.consume('203.0.113.30', tokenFp, TEST_SECRET)),
  );
  const allowedCount = results.filter((r) => r.allowed).length;
  const blockedCount = results.filter((r) => !r.allowed).length;
  assert.equal(allowedCount, 5);
  assert.equal(blockedCount, 3);
});

// ---------------------------------------------------------------------------
// 5. Expired bucket reuse & safe cleanup pruning
// ---------------------------------------------------------------------------
test('5. expired buckets reuse cleanly after window/block expiry and pruneExpired removes only old expired rows', async () => {
  const rlStore = createMockRateLimitStore();
  const limiter = createPostgresBootstrapRateLimiter(rlStore.createExecutor());
  const tokenA = hashToken('token-reuse-a');
  const tokenB = hashToken('token-active-b');

  // Exhaust and block IP A (6 attempts -> 30-min block).
  for (let i = 0; i < 6; i++) {
    await limiter.consume('203.0.113.40', tokenA, TEST_SECRET);
  }
  assert.equal((await limiter.consume('203.0.113.40', tokenA, TEST_SECRET)).allowed, false);

  // Advance 29 minutes: still blocked; prune must NOT remove active block.
  rlStore.advanceMs(29 * 60 * 1000);
  assert.equal((await limiter.consume('203.0.113.40', tokenA, TEST_SECRET)).allowed, false);
  assert.equal(await pruneExpiredBootstrapRateLimits(rlStore.createExecutor(), 24 * 60 * 60 * 1000), 0);

  // Advance 2 more minutes (total 31 min past block start): block expired -> resets to attempt 1.
  rlStore.advanceMs(2 * 60 * 1000);
  const resetAfterBlock = await limiter.consume('203.0.113.40', tokenA, TEST_SECRET);
  assert.equal(resetAfterBlock.allowed, true);
  const ipKeyA = computeBootstrapBucketKey('bootstrap_ip', '203.0.113.40', TEST_SECRET);
  assert.equal(rlStore.rows.get(ipKeyA)?.attemptCount, 1);

  // Advance past 15-min window + 24-hour retention; add a fresh active bucket B.
  rlStore.advanceMs(25 * 60 * 60 * 1000);
  await limiter.consume('203.0.113.41', tokenB, TEST_SECRET);

  // Cleanup must delete expired bucket A rows (2 rows: ip + token) and keep active bucket B rows (2 rows).
  const deleted = await limiter.pruneExpired(24 * 60 * 60 * 1000);
  assert.equal(deleted, 2);
  assert.equal(rlStore.rows.size, 2);

  // Database CHECK constraint rejects raw IP or raw token as bucket_key.
  const exec = rlStore.createExecutor();
  await assert.rejects(
    () =>
      exec.query(ATOMIC_BOOTSTRAP_RATE_LIMIT_UPSERT_SQL, [
        '203.0.113.99',
        'bootstrap_ip',
        BOOTSTRAP_RATE_LIMIT_POLICIES.bootstrap_ip.windowMs,
        5,
        1800000,
      ]),
    /bootstrap_rate_limits_key_format_check/,
  );
});

// ---------------------------------------------------------------------------
// 6. Absolute production/staging/invalid environment rejection BEFORE rate limit / DB
// ---------------------------------------------------------------------------
test('6. unconditionally rejects production, staging, missing env, bad DB name, bad fingerprint, and missing/disabled TLS BEFORE rate limiting or DB access', async () => {
  const rlStore = createMockRateLimitStore();
  const {repo, state} = createMockBootstrapRepository({dbNow: rlStore.getNow});
  const {rawToken} = seedToken(state);
  const initialDbCalls = state.dbCalls;

  const badTargets: BootstrapTargetEnv[] = [
    createValidTargetEnv({appEnv: 'production'}),
    createValidTargetEnv({nodeEnv: 'production'}),
    createValidTargetEnv({appEnv: 'staging'}),
    createValidTargetEnv({nodeEnv: 'staging'}),
    createValidTargetEnv({appEnv: ''}),
    createValidTargetEnv({nodeEnv: ''}),
    createValidTargetEnv({appEnv: 'test'}),
    createValidTargetEnv({expectedDevDbName: ''}),
    createValidTargetEnv({expectedDevDbName: '   '}),
    createValidTargetEnv({expectedDevDbName: 'wrong_db'}),
    createValidTargetEnv({expectedDevFingerprint: ''}),
    createValidTargetEnv({expectedDevFingerprint: 'not-a-hex-fp'}),
    createValidTargetEnv({expectedDevFingerprint: '000000000000'}),
    createValidTargetEnv({
      databaseUrl:
        'postgresql://mockuser:mockpass@ep-mock-dev-01.eu-west-2.aws.neon.tech/neondb',
    }),
    createValidTargetEnv({
      databaseUrl:
        'postgresql://mockuser:mockpass@ep-mock-dev-01.eu-west-2.aws.neon.tech/neondb?sslmode=disable',
    }),
    createValidTargetEnv({
      databaseUrl:
        'postgresql://mockuser:mockpass@ep-mock-dev-01.eu-west-2.aws.neon.tech/neondb?sslmode=prefer',
    }),
    createValidTargetEnv({
      databaseUrl: 'postgresql://mockuser:mockpass@db.example.org/neondb?sslmode=require',
    }),
    createValidTargetEnv({
      databaseUrl:
        'postgresql://mockuser:mockpass@ep-prod-01.eu-west-2.aws.neon.tech/neondb?sslmode=require',
    }),
  ];

  // Confirm no production override flag exists anywhere on valid target config.
  const validEnv = createValidTargetEnv();
  assert.equal('allowProductionBootstrap' in validEnv, false);

  for (const targetEnv of badTargets) {
    const check = assertStrictBootstrapDevelopmentEnvironment(targetEnv);
    assert.equal(check.ok, false);

    const result = await executeAdminBootstrap(createDeps(repo, rlStore, {targetEnv}), {
      bootstrapToken: rawToken,
      email: TEST_ADMIN_EMAIL,
      password: TEST_STRONG_PASSWORD,
      firstName: 'Adaeze',
      lastName: 'Okonkwo',
      ipAddress: '198.51.100.25',
    });
    assert.equal(result.ok, false);
    assert.equal(result.status, 403);
  }

  // Must fail closed BEFORE touching rate limiter or database!
  assert.equal(rlStore.getQueryCount(), 0);
  assert.equal(state.dbCalls, initialDbCalls);
  assert.equal(
    assertStrictBootstrapDevelopmentEnvironment(createValidTargetEnv({appEnv: 'production'})).ok,
    false,
  );
  assert.equal(
    BOOTSTRAP_DEV_ONLY_MESSAGE.length > 0,
    true,
  );
});

// ---------------------------------------------------------------------------
// 7. Distinct PostgreSQL error mapping (no collapsed 22012 ambiguity)
// ---------------------------------------------------------------------------
test('7. mapPgErrorToBootstrapError distinguishes initialization, token, missing seed, and duplicate email errors', () => {
  assert.equal(
    mapPgErrorToBootstrapError({code: '23505', constraint: 'system_initialization_pkey'})?.code,
    'ALREADY_INITIALIZED',
  );
  assert.equal(
    mapPgErrorToBootstrapError({code: '23505', constraint: 'users_email_lower_uniq'})?.code,
    'DUPLICATE_EMAIL',
  );
  assert.equal(
    mapPgErrorToBootstrapError({
      code: '22P02',
      message: 'invalid input syntax for type integer: "JNX_ERR_ALREADY_INITIALIZED"',
    })?.code,
    'ALREADY_INITIALIZED',
  );
  assert.equal(
    mapPgErrorToBootstrapError({
      code: '22P02',
      message: 'invalid input syntax for type integer: "JNX_ERR_TOKEN_INVALID_OR_CONSUMED"',
    })?.code,
    'TOKEN_INVALID_OR_CONSUMED',
  );
  assert.equal(
    mapPgErrorToBootstrapError({
      code: '22P02',
      message: 'invalid input syntax for type integer: "JNX_ERR_MISSING_DEPARTMENT"',
    })?.code,
    'REQUIRED_SEED_MISSING',
  );
  assert.equal(
    mapPgErrorToBootstrapError({
      code: '22P02',
      message: 'invalid input syntax for type integer: "JNX_ERR_MISSING_ROLE"',
    })?.code,
    'REQUIRED_SEED_MISSING',
  );
  assert.equal(
    mapPgErrorToBootstrapError({code: '22012', message: 'division by zero'})?.code,
    'TOKEN_INVALID_OR_CONSUMED',
  );
  assert.equal(mapPgErrorToBootstrapError({code: '08006', message: 'connection failure'}), null);
});

// ---------------------------------------------------------------------------
// 8. Token validation, expiry (DB clock), consumed, permanent closure, emails, duplicates
// ---------------------------------------------------------------------------
test('8. rejects malformed/unknown/expired/consumed/wrong-env tokens, synthetic emails, duplicate emails, and post-init reuse', async () => {
  const rlStore = createMockRateLimitStore();
  const {repo, state} = createMockBootstrapRepository({dbNow: rlStore.getNow});
  const expired = seedToken(state, {expiresAt: new Date('2026-12-25T11:59:59.000Z')});
  const consumed = seedToken(state, {consumedAt: new Date('2026-12-25T10:00:00.000Z')});
  const wrongEnv = seedToken(state, {environment: 'staging'});
  const validA = seedToken(state);
  const validB = seedToken(state);

  const call = (token: string, ip: string, email = TEST_ADMIN_EMAIL) =>
    executeAdminBootstrap(createDeps(repo, rlStore), {
      bootstrapToken: token,
      email,
      password: TEST_STRONG_PASSWORD,
      firstName: 'Adaeze',
      lastName: 'Okonkwo',
      ipAddress: ip,
    });

  // Malformed & unknown
  for (const bad of ['', 'short', 'x'.repeat(300), generateOpaqueToken(32).rawToken]) {
    assert.equal((await call(bad, '198.51.100.1')).status, 403);
  }
  assert.equal((await call(expired.rawToken, '198.51.100.2')).status, 403);
  assert.equal((await call(consumed.rawToken, '198.51.100.3')).status, 403);
  assert.equal((await call(wrongEnv.rawToken, '198.51.100.4')).status, 403);

  // Synthetic & RFC 2606 domains
  for (const badEmail of [
    'demo.admin@synthetic.example.invalid',
    'admin@jonex.test',
    'admin@example.com',
  ]) {
    assert.equal(validateBootstrapEmail(badEmail).ok, false);
    assert.equal((await call(validA.rawToken, '198.51.100.5', badEmail)).status, 400);
  }

  // Case-insensitive duplicate email
  const dupId = randomUUID();
  state.users.set(dupId, {
    id: dupId,
    email: 'existing@jonexhospital.ng',
    passwordHash: 'scrypt$v1$x',
    isActive: true,
    isSynthetic: false,
    mustChangePassword: false,
    passwordChangedAt: new Date(),
    mfaEnabled: false,
    mfaEnrolledAt: null,
    failedLoginAttempts: 0,
    lockedUntil: null,
  });
  assert.equal((await call(validA.rawToken, '198.51.100.6', 'EXISTING@JonexHospital.NG')).status, 409);

  // Complete bootstrap once, then ensure second valid token is permanently rejected.
  assert.equal((await call(validA.rawToken, '198.51.100.7')).status, 201);
  const closed = await call(validB.rawToken, '198.51.100.8', 'second@jonexhospital.ng');
  assert.equal(closed.status, 403);
  assert.equal(closed.body.error, GENERIC_BOOTSTRAP_DENIED_MESSAGE);
  assert.equal(state.auditLogs.at(-1)?.action, AUTH_AUDIT_ACTIONS.BOOTSTRAP_REJECTED_CLOSED);
  assert.equal(state.tokens.get(validB.tokenId)?.consumedAt, null);
});

// ---------------------------------------------------------------------------
// 9. Password NFKC normalization & personal-identifier rejection
// ---------------------------------------------------------------------------
test('9. password policy normalizes NFKC consistently and rejects personal identifiers and weak phrases', () => {
  const ctx = {
    email: 'adaeze.okonkwo@jonexhospital.ng',
    firstName: 'Adaeze',
    lastName: 'Okonkwo',
  };
  assert.equal(validatePasswordPolicy('Safe-Adaeze-Clinic-99!', ctx).ok, false);
  assert.equal(validatePasswordPolicy('Safe-OKONKWO-Clinic-99!', ctx).ok, false);
  assert.equal(validatePasswordPolicy('Safe-adaeze.okonkwo-99!', ctx).ok, false);
  // Fullwidth NFKC equivalent of "password123456" must be normalized and rejected.
  assert.equal(validatePasswordPolicy('\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44\uff11\uff12\uff13\uff14\uff15\uff16', ctx).ok, false);
  assert.equal(validatePasswordPolicy('short', ctx).ok, false);
  assert.equal(validatePasswordPolicy(TEST_STRONG_PASSWORD, ctx).ok, true);
});

// ---------------------------------------------------------------------------
// 10. Concurrent bootstrap across two HTTP router instances sharing storage
// ---------------------------------------------------------------------------
test('10. concurrent HTTP bootstrap requests across two app instances allow exactly one winner and enforce Origin/CSRF', async () => {
  const rlStore = createMockRateLimitStore();
  const {repo, state} = createMockBootstrapRepository({
    includeSyntheticAdmin: true,
    txDelayMs: 25,
    dbNow: rlStore.getNow,
  });
  const tokenA = seedToken(state);
  const tokenB = seedToken(state);
  const {deps: authDeps} = createMockAuthDeps({
    mfaEnabled: false,
    authMethod: 'password',
    roles: [],
    permissions: [],
  });

  const makeServer = () => {
    const app = express();
    app.use(express.json());
    app.use(
      '/api/auth',
      createAuthRouter(
        () => authDeps,
        () => createDeps(repo, rlStore),
      ),
    );
    return startTestServer(app);
  };

  const srv1 = await makeServer();
  const srv2 = await makeServer();
  try {
    const csrf1 = buildPreAuthCsrfCookieAndHeader();
    const csrf2 = buildPreAuthCsrfCookieAndHeader();

    // Missing Origin and invalid CSRF rejected with 403 + no-store
    const noOrigin = await fetch(`${srv1.baseUrl}/api/auth/bootstrap-admin`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: csrf1.cookie,
        [CSRF_HEADER_NAME]: csrf1.header,
      },
      body: JSON.stringify({}),
    });
    assert.equal(noOrigin.status, 403);
    assert.equal(noOrigin.headers.get('cache-control'), 'no-store');

    const badCsrf = await fetch(`${srv2.baseUrl}/api/auth/bootstrap-admin`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TEST_ORIGIN,
        Cookie: csrf2.cookie,
        [CSRF_HEADER_NAME]: 'bad-csrf',
      },
      body: JSON.stringify({}),
    });
    assert.equal(badCsrf.status, 403);

    // Concurrent valid requests against srv1 and srv2
    const [res1, res2] = await Promise.all([
      fetch(`${srv1.baseUrl}/api/auth/bootstrap-admin`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: TEST_ORIGIN,
          Cookie: csrf1.cookie,
          [CSRF_HEADER_NAME]: csrf1.header,
        },
        body: JSON.stringify({
          bootstrapToken: tokenA.rawToken,
          email: 'director.one@jonexhospital.ng',
          password: TEST_STRONG_PASSWORD,
          firstName: 'Chidi',
          lastName: 'Eze',
        }),
      }),
      fetch(`${srv2.baseUrl}/api/auth/bootstrap-admin`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: TEST_ORIGIN,
          Cookie: csrf2.cookie,
          [CSRF_HEADER_NAME]: csrf2.header,
        },
        body: JSON.stringify({
          bootstrapToken: tokenB.rawToken,
          email: 'director.two@jonexhospital.ng',
          password: TEST_STRONG_PASSWORD,
          firstName: 'Ngozi',
          lastName: 'Obi',
        }),
      }),
    ]);

    const statuses = [res1.status, res2.status].sort((a, b) => a - b);
    assert.deepEqual(statuses, [201, 403]);
    assert.equal([...state.users.values()].filter((u) => !u.isSynthetic).length, 1);
  } finally {
    await srv1.close();
    await srv2.close();
  }
});

// ---------------------------------------------------------------------------
// 11. Atomic rollback + sanitized unexpected-error audit event
// ---------------------------------------------------------------------------
test('11. rolls back all writes on transaction failure and emits sanitized failure audit log', async () => {
  for (const failStep of ['user_roles', 'system_initialization_link'] as const) {
    const rlStore = createMockRateLimitStore();
    const {repo, state} = createMockBootstrapRepository({failStep, dbNow: rlStore.getNow});
    const {rawToken, tokenId} = seedToken(state);

    await assert.rejects(() =>
      executeAdminBootstrap(createDeps(repo, rlStore), {
        bootstrapToken: rawToken,
        email: TEST_ADMIN_EMAIL,
        password: TEST_STRONG_PASSWORD,
        firstName: 'Adaeze',
        lastName: 'Okonkwo',
        ipAddress: '198.51.100.23',
      }),
    );

    assert.equal(state.users.size, 0);
    assert.equal(state.staffProfiles.size, 0);
    assert.equal(state.userRoles.length, 0);
    assert.equal(state.systemInitialization, null);
    assert.equal(state.tokens.get(tokenId)?.consumedAt, null);
    assert.equal(
      state.auditLogs.some((a) => a.action === AUTH_AUDIT_ACTIONS.BOOTSTRAP_SUCCEEDED),
      false,
    );
    const failAudit = state.auditLogs.find(
      (a) =>
        a.action === AUTH_AUDIT_ACTIONS.BOOTSTRAP_FAILED &&
        a.metadata?.['reason'] === 'unexpected_transaction_error',
    );
    assert.ok(failAudit);
    assert.equal(failAudit.metadata?.['bootstrapRecordId'], tokenId);
    assert.equal(JSON.stringify(failAudit).includes(rawToken), false);
    assert.equal(JSON.stringify(failAudit).includes(TEST_STRONG_PASSWORD), false);
  }
});

// ---------------------------------------------------------------------------
// 12. Existing real super_admin blocks; synthetic super_admin does not; MFA gating
// ---------------------------------------------------------------------------
test('12. existing real super_admin blocks bootstrap; pre-MFA super_admin remains restricted until MFA is verified', async () => {
  const rlStore = createMockRateLimitStore();
  const {repo, state} = createMockBootstrapRepository({
    initialRealAdmin: true,
    dbNow: rlStore.getNow,
  });
  const {rawToken} = seedToken(state);
  const blocked = await executeAdminBootstrap(createDeps(repo, rlStore), {
    bootstrapToken: rawToken,
    email: TEST_ADMIN_EMAIL,
    password: TEST_STRONG_PASSWORD,
    firstName: 'Adaeze',
    lastName: 'Okonkwo',
    ipAddress: '198.51.100.26',
  });
  assert.equal(blocked.status, 403);

  const {deps, rawSessionToken, sessionId, auditLogs} = createMockAuthDeps({
    mfaEnabled: false,
    authMethod: 'password',
    roles: [{slug: 'super_admin', name: 'Super Administrator'}],
    permissions: ['patients:read', 'settings:write', 'staff:read'],
  });

  const app = express();
  app.use(express.json());
  app.use('/api/auth', createAuthRouter(() => deps));
  app.get(
    '/api/admin/settings',
    requireAuthenticatedUser(() => deps),
    requirePermission('settings:write', () => deps),
    (req: AuthenticatedRequest, res) => {
      res.status(200).json({ok: true, userId: req.auth?.user.id});
    },
  );

  const {baseUrl, close} = await startTestServer(app);
  try {
    const cookie = `${PROD_SESSION_COOKIE_NAME}=${rawSessionToken}`;
    const sessionRes = await fetch(`${baseUrl}/api/auth/session`, {headers: {Cookie: cookie}});
    assert.equal(sessionRes.status, 200);
    const sessionJson = (await sessionRes.json()) as {
      permissions: string[];
      mfaEnrollmentRequired: boolean;
    };
    assert.deepEqual(sessionJson.permissions, []);
    assert.equal(sessionJson.mfaEnrollmentRequired, true);

    const protectedRes = await fetch(`${baseUrl}/api/admin/settings`, {headers: {Cookie: cookie}});
    assert.equal(protectedRes.status, 403);
    assert.equal(((await protectedRes.json()) as {code?: string}).code, 'MFA_REQUIRED');
    assert.ok(
      auditLogs.some(
        (a) =>
          a.action === AUTH_AUDIT_ACTIONS.AUTHORIZATION_DENIED &&
          a.metadata?.['reason'] === 'mfa_required',
      ),
    );

    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: {
        Origin: TEST_ORIGIN,
        Cookie: cookie,
        [CSRF_HEADER_NAME]: deriveSessionCsrfToken(sessionId, TEST_SECRET),
      },
    });
    assert.equal(logoutRes.status, 200);
  } finally {
    await close();
  }

  assert.equal(
    isMfaRestrictedAdminSession({
      user: {
        id: 'u1',
        email: TEST_ADMIN_EMAIL,
        firstName: 'Adaeze',
        lastName: 'Okonkwo',
        jobTitle: 'Medical Director',
        mustChangePassword: false,
        mfaEnabled: true,
      },
      roles: [{slug: 'super_admin', name: 'Super Administrator'}],
      permissions: ['settings:write'],
      session: {
        id: sessionId,
        createdAt: new Date().toISOString(),
        lastSeenAt: new Date().toISOString(),
        idleExpiresAt: new Date().toISOString(),
        expiresAt: new Date().toISOString(),
        authMethod: 'password_totp',
      },
      csrfToken: 'csrf',
    }),
    false,
  );
});
