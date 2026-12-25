import assert from 'node:assert/strict';
import express from 'express';
import type {AddressInfo} from 'node:net';
import test from 'node:test';
import {
  appendAuditLog,
  AUTH_AUDIT_ACTIONS,
  INSERT_AUDIT_LOG_SQL,
  sanitizeAuditMetadata,
  type AuditLogWriteInput,
} from './audit.ts';
import {inspectAuthRuntimeConfig, loadAuthRuntimeConfig} from './config.ts';
import {
  PREAUTH_CSRF_COOKIE_NAME,
  PROD_SESSION_COOKIE_NAME,
  SESSION_ABSOLUTE_TIMEOUT_MS,
  SESSION_IDLE_TIMEOUT_MS,
} from './cookies.ts';
import {CSRF_HEADER_NAME, derivePreAuthCsrfToken} from './csrf.ts';
import {
  createAuthRouter,
  requireAuthenticatedUser,
  requirePermission,
  type AuthenticatedRequest,
} from './middleware.ts';
import {
  createConcurrencyLimiter,
  hashPassword,
  ScryptConcurrencyError,
  SYNTHETIC_LOCKED_PASSWORD_SENTINEL,
} from './password.ts';
import type {SqlQueryExecutor} from './rate-limit.ts';
import type {
  AuthRepository,
  AuthSessionRecord,
  AuthUserRecord,
  CreateSessionInput,
  RevokeSessionResult,
  RoleSummary,
} from './repository.ts';
import {
  authenticateStaffLogin,
  GENERIC_LOGIN_ERROR_MESSAGE,
  logoutSession,
  validateSessionToken,
  type AuthServiceDeps,
} from './service.ts';
import {generateOpaqueToken, hashToken} from './tokens.ts';

const TEST_SECRET = 'phase3b-unit-test-only-secret-at-least-32-chars!!';
const TEST_ORIGIN = 'https://portal.jonexhospital.test';
const TEST_PASSWORD = 'Amber-Ward-Microscope-741!';

let cachedValidHashPromise: Promise<string> | null = null;
function getValidTestHash(): Promise<string> {
  if (!cachedValidHashPromise) {
    cachedValidHashPromise = hashPassword(TEST_PASSWORD);
  }
  return cachedValidHashPromise;
}

interface MockRateLimitRow {
  attemptCount: number;
  windowStartedAt: Date;
  blockedUntil: Date | null;
}

interface MockDbState {
  users: Map<string, AuthUserRecord>;
  sessionsById: Map<string, AuthSessionRecord & {tokenHash: string}>;
  sessionIdByTokenHash: Map<string, string>;
  rolesByUserId: Map<string, RoleSummary[]>;
  permissionsByUserId: Map<string, Set<string>>;
  rateLimits: Map<string, MockRateLimitRow>;
  auditLogs: AuditLogWriteInput[];
  failedAttemptIncrements: number;
  successfulLoginUpdates: number;
}

function createMockRepository(initialUsers: AuthUserRecord[] = []): {
  repo: AuthRepository;
  state: MockDbState;
} {
  const state: MockDbState = {
    users: new Map(initialUsers.map((u) => [u.id, {...u}])),
    sessionsById: new Map(),
    sessionIdByTokenHash: new Map(),
    rolesByUserId: new Map(),
    permissionsByUserId: new Map(),
    rateLimits: new Map(),
    auditLogs: [],
    failedAttemptIncrements: 0,
    successfulLoginUpdates: 0,
  };

  let sessionSeq = 0;

  const executor: SqlQueryExecutor = {
    async query(text, values = []) {
      if (text.includes('INSERT INTO "public"."auth_rate_limits"')) {
        const bucketKey = String(values[0]);
        const now = new Date(String(values[2]));
        const windowMs = Number(values[3]);
        const maxAttempts = Number(values[4]);
        const blockMs = Number(values[5]);
        const existing = state.rateLimits.get(bucketKey);

        if (existing?.blockedUntil && existing.blockedUntil.getTime() > now.getTime()) {
          return {
            rows: [
              {
                attempt_count: existing.attemptCount,
                window_started_at: existing.windowStartedAt.toISOString(),
                blocked_until: existing.blockedUntil.toISOString(),
              },
            ],
          };
        }

        const expired =
          !existing ||
          now.getTime() - existing.windowStartedAt.getTime() >= windowMs ||
          (existing.blockedUntil !== null && existing.blockedUntil.getTime() <= now.getTime());

        const windowStartedAt = expired ? now : existing.windowStartedAt;
        const attemptCount = expired ? 1 : existing.attemptCount + 1;
        const blockedUntil =
          attemptCount > maxAttempts ? new Date(now.getTime() + blockMs) : null;

        state.rateLimits.set(bucketKey, {attemptCount, windowStartedAt, blockedUntil});
        return {
          rows: [
            {
              attempt_count: attemptCount,
              window_started_at: windowStartedAt.toISOString(),
              blocked_until: blockedUntil ? blockedUntil.toISOString() : null,
            },
          ],
        };
      }

      if (text.includes('DELETE FROM "public"."auth_rate_limits"')) {
        state.rateLimits.delete(String(values[0]));
        return {rows: []};
      }

      throw new Error(`Unexpected SQL in mock executor: ${text.slice(0, 80)}`);
    },
  };

  const repo: AuthRepository = {
    executor,

    async findUserByNormalizedEmail(normalizedEmail: string) {
      for (const user of state.users.values()) {
        if (user.email.trim().toLowerCase() === normalizedEmail) {
          return {...user};
        }
      }
      return null;
    },

    async recordSuccessfulLogin(userId: string, now: Date) {
      state.successfulLoginUpdates += 1;
      const user = state.users.get(userId);
      if (user) {
        state.users.set(userId, {
          ...user,
          lastLoginAt: now,
          failedLoginAttempts: 0,
          lockedUntil: null,
        });
      }
    },

    async recordFailedLoginAttempt(userId: string) {
      state.failedAttemptIncrements += 1;
      const user = state.users.get(userId);
      if (user) {
        state.users.set(userId, {
          ...user,
          failedLoginAttempts: user.failedLoginAttempts + 1,
        });
      }
    },

    async createSession(input: CreateSessionInput) {
      sessionSeq += 1;
      const id = `mock-session-${sessionSeq}`;
      const record: AuthSessionRecord & {tokenHash: string} = {
        id,
        userId: input.userId,
        tokenHash: input.tokenHash,
        expiresAt: input.expiresAt,
        revokedAt: null,
        ipAddress: input.ipAddress,
        userAgent: input.userAgent,
        lastSeenAt: input.lastSeenAt,
        mfaVerifiedAt: null,
        authMethod: input.authMethod,
        createdAt: input.lastSeenAt,
      };
      state.sessionsById.set(id, record);
      state.sessionIdByTokenHash.set(input.tokenHash, id);
      const {tokenHash: _omit, ...publicRecord} = record;
      void _omit;
      return publicRecord;
    },

    async findSessionWithUserByTokenHash(tokenHash: string) {
      const id = state.sessionIdByTokenHash.get(tokenHash);
      if (!id) {
        return null;
      }
      const session = state.sessionsById.get(id);
      if (!session) {
        return null;
      }
      const user = state.users.get(session.userId);
      if (!user) {
        return null;
      }
      const {tokenHash: _omit, ...publicSession} = session;
      void _omit;
      return {session: publicSession, user: {...user}};
    },

    async touchSessionLastSeen(sessionId: string, now: Date) {
      const session = state.sessionsById.get(sessionId);
      if (session && !session.revokedAt) {
        state.sessionsById.set(sessionId, {...session, lastSeenAt: now});
      }
    },

    async revokeSessionById(sessionId: string, now: Date): Promise<RevokeSessionResult | null> {
      const session = state.sessionsById.get(sessionId);
      if (!session) {
        return null;
      }
      const newlyRevoked = session.revokedAt === null;
      if (newlyRevoked) {
        state.sessionsById.set(sessionId, {...session, revokedAt: now});
      }
      return {id: session.id, userId: session.userId, newlyRevoked};
    },

    async revokeSessionByTokenHash(tokenHash: string, now: Date): Promise<RevokeSessionResult | null> {
      const id = state.sessionIdByTokenHash.get(tokenHash);
      if (!id) {
        return null;
      }
      return this.revokeSessionById(id, now);
    },

    async getUserRolesAndPermissions(userId: string) {
      const roles = [...(state.rolesByUserId.get(userId) ?? [])].sort((a, b) =>
        a.slug.localeCompare(b.slug),
      );
      const permissions = [...(state.permissionsByUserId.get(userId) ?? new Set<string>())].sort();
      return {roles, permissions};
    },

    async userHasPermission(userId: string, permissionCode: string) {
      return state.permissionsByUserId.get(userId)?.has(permissionCode) ?? false;
    },

    async appendAuditLog(entry: AuditLogWriteInput) {
      state.auditLogs.push({
        ...entry,
        metadata: sanitizeAuditMetadata(entry.metadata),
      });
    },
  };

  return {repo, state};
}

function makeUser(overrides: Partial<AuthUserRecord> = {}): AuthUserRecord {
  return {
    id: 'user-active-1',
    email: 'Staff.One@Jonex.Test',
    passwordHash: null,
    isActive: true,
    isSynthetic: false,
    failedLoginAttempts: 0,
    lockedUntil: null,
    lastLoginAt: null,
    mustChangePassword: false,
    passwordChangedAt: new Date('2026-12-01T00:00:00.000Z'),
    mfaEnabled: false,
    mfaEnrolledAt: null,
    firstName: 'Ada',
    lastName: 'Okafor',
    jobTitle: 'Nursing Lead',
    ...overrides,
  };
}

function extractRawCookieValue(setCookieHeader: string, cookieName: string): string {
  const prefix = `${cookieName}=`;
  const start = setCookieHeader.indexOf(prefix);
  assert.ok(start !== -1, `Cookie ${cookieName} not found in Set-Cookie header`);
  const valueStart = start + prefix.length;
  const end = setCookieHeader.indexOf(';', valueStart);
  return end === -1 ? setCookieHeader.slice(valueStart) : setCookieHeader.slice(valueStart, end);
}

test('mocked login succeeds with normalized email, stores SHA-256 hash only, emits hardened cookie, and logs audit', async () => {
  const validHash = await getValidTestHash();
  const user = makeUser({passwordHash: validHash});
  const {repo, state} = createMockRepository([user]);
  state.rolesByUserId.set(user.id, [{slug: 'nurse', name: 'Nurse'}]);
  state.permissionsByUserId.set(user.id, new Set(['appointments.read', 'appointments.update']));

  let currentTime = new Date('2026-12-24T12:00:00.000Z');
  const deps: AuthServiceDeps = {
    repo,
    config: {sessionSecret: TEST_SECRET, appOriginEnv: TEST_ORIGIN},
    now: () => currentTime,
  };

  const result = await authenticateStaffLogin(deps, {
    email: '  STAFF.ONE@jonex.test  ',
    password: TEST_PASSWORD,
    ipAddress: '198.51.100.12',
    userAgent: 'UnitTestBrowser/1.0',
  });

  assert.equal(result.ok, true);
  assert.equal(result.status, 200);
  assert.equal(result.body.authenticated, true);
  assert.equal(result.body.user.email, 'Staff.One@Jonex.Test');
  assert.equal('passwordHash' in result.body.user, false);
  assert.equal('tokenHash' in result.body, false);
  assert.equal('rawToken' in result.body, false);
  assert.deepEqual(result.body.roles, [{slug: 'nurse', name: 'Nurse'}]);
  assert.deepEqual(result.body.permissions, ['appointments.read', 'appointments.update']);
  assert.ok(result.body.csrfToken.length >= 32);

  // Verify __Host-jnx_session cookie attributes
  const sessionCookie = result.cookies.find((c) => c.startsWith(`${PROD_SESSION_COOKIE_NAME}=`));
  assert.ok(sessionCookie);
  assert.ok(sessionCookie.includes('HttpOnly'));
  assert.ok(sessionCookie.includes('Secure'));
  assert.ok(sessionCookie.includes('SameSite=Lax'));
  assert.ok(sessionCookie.includes('Path=/'));
  assert.equal(/Domain=/i.test(sessionCookie), false);

  // Pre-auth CSRF cookie must be cleared after login
  const clearedPreAuth = result.cookies.find((c) => c.startsWith(`${PREAUTH_CSRF_COOKIE_NAME}=;`));
  assert.ok(clearedPreAuth && clearedPreAuth.includes('Max-Age=0'));

  // Raw token must never be stored in DB — only SHA-256 hash
  const rawToken = extractRawCookieValue(sessionCookie, PROD_SESSION_COOKIE_NAME);
  const storedSession = state.sessionsById.get(result.body.session.id);
  assert.ok(storedSession);
  assert.equal(storedSession.tokenHash, hashToken(rawToken));
  assert.notEqual(storedSession.tokenHash, rawToken);

  assert.equal(state.successfulLoginUpdates, 1);
  assert.equal(state.auditLogs.at(-1)?.action, AUTH_AUDIT_ACTIONS.LOGIN_SUCCEEDED);

  // Validate active session works and returns safe profile + permissions
  currentTime = new Date(currentTime.getTime() + 2 * 60 * 1000);
  const validation = await validateSessionToken(deps, rawToken, '198.51.100.12');
  assert.equal(validation.ok, true);
  assert.equal(validation.context.user.id, user.id);
  assert.equal(validation.context.csrfToken, result.body.csrfToken);

  // Test session rotation on subsequent login
  const rotated = await authenticateStaffLogin(deps, {
    email: 'staff.one@jonex.test',
    password: TEST_PASSWORD,
    ipAddress: '198.51.100.12',
    userAgent: 'UnitTestBrowser/1.0',
    existingSessionToken: rawToken,
  });
  assert.equal(rotated.ok, true);
  assert.notEqual(rotated.body.session.id, result.body.session.id);
  assert.ok(state.sessionsById.get(result.body.session.id)?.revokedAt !== null);
  assert.ok(
    state.auditLogs.some(
      (l) =>
        l.action === AUTH_AUDIT_ACTIONS.SESSION_REVOKED &&
        l.metadata?.['reason'] === 'session_rotation_on_login',
    ),
  );
});

test('mocked login rejects invalid password, unknown email, synthetic, locked sentinel, and inactive accounts with generic errors', async () => {
  const validHash = await getValidTestHash();
  const activeUser = makeUser({id: 'u-active', email: 'active@jonex.test', passwordHash: validHash});
  const syntheticUser = makeUser({
    id: 'u-synth',
    email: 'synth@synthetic.example.invalid',
    passwordHash: validHash,
    isSynthetic: true,
    isActive: true,
  });
  const sentinelUser = makeUser({
    id: 'u-sentinel',
    email: 'locked@jonex.test',
    passwordHash: SYNTHETIC_LOCKED_PASSWORD_SENTINEL,
    isSynthetic: false,
    isActive: true,
  });
  const inactiveUser = makeUser({
    id: 'u-inactive',
    email: 'inactive@jonex.test',
    passwordHash: validHash,
    isSynthetic: false,
    isActive: false,
  });
  const nullHashUser = makeUser({
    id: 'u-nullhash',
    email: 'nullhash@jonex.test',
    passwordHash: null,
    isSynthetic: false,
    isActive: true,
  });

  const {repo, state} = createMockRepository([
    activeUser,
    syntheticUser,
    sentinelUser,
    inactiveUser,
    nullHashUser,
  ]);
  const deps: AuthServiceDeps = {
    repo,
    config: {sessionSecret: TEST_SECRET, appOriginEnv: TEST_ORIGIN},
  };

  const cases = [
    {email: 'active@jonex.test', password: 'Wrong-Password-Value-999!', expectedReason: 'invalid_credentials'},
    {email: 'nobody@jonex.test', password: TEST_PASSWORD, expectedReason: 'account_not_found'},
    {email: 'synth@synthetic.example.invalid', password: TEST_PASSWORD, expectedReason: 'account_synthetic'},
    {email: 'locked@jonex.test', password: SYNTHETIC_LOCKED_PASSWORD_SENTINEL, expectedReason: 'account_locked_sentinel'},
    {email: 'inactive@jonex.test', password: TEST_PASSWORD, expectedReason: 'account_inactive'},
    {email: 'nullhash@jonex.test', password: TEST_PASSWORD, expectedReason: 'account_missing_hash'},
  ];

  for (let i = 0; i < cases.length; i++) {
    const c = cases[i];
    const res = await authenticateStaffLogin(deps, {
      email: c.email,
      password: c.password,
      ipAddress: `198.51.100.${50 + i}`,
      userAgent: 'TestAgent',
    });
    assert.equal(res.ok, false, `Expected failure for ${c.email}`);
    assert.equal(res.status, 401);
    assert.equal(res.body.error, GENERIC_LOGIN_ERROR_MESSAGE);
    const lastAudit = state.auditLogs.at(-1);
    assert.equal(lastAudit?.action, AUTH_AUDIT_ACTIONS.LOGIN_FAILED);
    assert.equal(lastAudit?.metadata?.['reason'], c.expectedReason);
  }

  // Only the active non-synthetic user should increment failed_login_attempts
  assert.equal(state.failedAttemptIncrements, 1);
  assert.equal(state.sessionsById.size, 0);
});

test('mocked login enforces durable rate limiting and returns 429 with Retry-After', async () => {
  const {repo, state} = createMockRepository([]);
  const now = new Date('2026-12-24T12:00:00.000Z');
  const deps: AuthServiceDeps = {
    repo,
    config: {sessionSecret: TEST_SECRET, appOriginEnv: TEST_ORIGIN},
    now: () => now,
  };

  for (let i = 1; i <= 5; i++) {
    const res = await authenticateStaffLogin(deps, {
      email: 'target@jonex.test',
      password: 'Wrong-Password-Attempt-1!',
      ipAddress: '203.0.113.9',
      userAgent: 'Test',
    });
    assert.equal(res.ok, false);
    assert.equal(res.status, 401);
  }

  const throttled = await authenticateStaffLogin(deps, {
    email: 'target@jonex.test',
    password: 'Wrong-Password-Attempt-6!',
    ipAddress: '203.0.113.9',
    userAgent: 'Test',
  });
  assert.equal(throttled.ok, false);
  assert.equal(throttled.status, 429);
  assert.ok((throttled.retryAfterSeconds ?? 0) > 0);
  assert.equal(state.auditLogs.at(-1)?.action, AUTH_AUDIT_ACTIONS.LOGIN_RATE_LIMITED);
});

test('bounded concurrency limiter caps active work, queues FIFO, rejects overflow, and releases on error', async () => {
  const limiter = createConcurrencyLimiter({maxConcurrent: 2, maxQueue: 1, waitTimeoutMs: 500});
  let current = 0;
  let maxObserved = 0;
  const order: string[] = [];

  const hold = (label: string, ms: number, shouldThrow = false) =>
    limiter.run(async () => {
      current += 1;
      maxObserved = Math.max(maxObserved, current);
      order.push(`start:${label}`);
      await new Promise((r) => setTimeout(r, ms));
      current -= 1;
      if (shouldThrow) {
        throw new Error('boom');
      }
      return label;
    });

  const p1 = hold('a', 40, true).catch((err: Error) => err.message);
  const p2 = hold('b', 40);
  const p3 = hold('c', 10);
  const p4 = hold('d', 10); // Exceeds maxConcurrent (2) + maxQueue (1)

  await assert.rejects(() => p4, ScryptConcurrencyError);
  const [r1, r2, r3] = await Promise.all([p1, p2, p3]);
  assert.equal(r1, 'boom');
  assert.equal(r2, 'b');
  assert.equal(r3, 'c');
  assert.equal(maxObserved, 2);
  assert.equal(order[2], 'start:c');
  assert.equal(limiter.stats().active, 0);
  assert.equal(limiter.stats().queued, 0);
});

test('mocked session enforces 30-minute idle expiration, 12-hour absolute expiration, and revocation on logout', async () => {
  const validHash = await getValidTestHash();
  const user = makeUser({passwordHash: validHash});
  const {repo, state} = createMockRepository([user]);
  let now = new Date('2026-12-24T12:00:00.000Z');
  const deps: AuthServiceDeps = {
    repo,
    config: {sessionSecret: TEST_SECRET, appOriginEnv: TEST_ORIGIN},
    now: () => now,
  };

  // Idle expiration
  const loginIdle = await authenticateStaffLogin(deps, {
    email: user.email,
    password: TEST_PASSWORD,
    ipAddress: '198.51.100.1',
    userAgent: 'Test',
  });
  assert.equal(loginIdle.ok, true);
  const idleRawToken = extractRawCookieValue(loginIdle.cookies[0], PROD_SESSION_COOKIE_NAME);

  now = new Date(now.getTime() + SESSION_IDLE_TIMEOUT_MS);
  const idleCheck = await validateSessionToken(deps, idleRawToken, '198.51.100.1');
  assert.equal(idleCheck.ok, false);
  assert.equal(idleCheck.reason, 'expired_idle');
  assert.ok(state.sessionsById.get(loginIdle.body.session.id)?.revokedAt !== null);

  // Absolute expiration (even with activity every 20 minutes)
  now = new Date('2026-12-24T13:00:00.000Z');
  const loginAbs = await authenticateStaffLogin(deps, {
    email: user.email,
    password: TEST_PASSWORD,
    ipAddress: '198.51.100.2',
    userAgent: 'Test',
  });
  assert.equal(loginAbs.ok, true);
  const absRawToken = extractRawCookieValue(loginAbs.cookies[0], PROD_SESSION_COOKIE_NAME);

  now = new Date(now.getTime() + SESSION_ABSOLUTE_TIMEOUT_MS - 10_000);
  const absSession = state.sessionsById.get(loginAbs.body.session.id)!;
  state.sessionsById.set(loginAbs.body.session.id, {
    ...absSession,
    lastSeenAt: new Date(now.getTime() - 5_000),
  });
  assert.equal((await validateSessionToken(deps, absRawToken, '198.51.100.2')).ok, true);

  now = new Date(now.getTime() + 10_000);
  const absCheck = await validateSessionToken(deps, absRawToken, '198.51.100.2');
  assert.equal(absCheck.ok, false);
  assert.equal(absCheck.reason, 'expired_absolute');

  // Explicit logout revokes session and clears cookie
  now = new Date('2026-12-25T05:00:00.000Z');
  const loginLogout = await authenticateStaffLogin(deps, {
    email: user.email,
    password: TEST_PASSWORD,
    ipAddress: '198.51.100.3',
    userAgent: 'Test',
  });
  assert.equal(loginLogout.ok, true);
  const logoutRawToken = extractRawCookieValue(loginLogout.cookies[0], PROD_SESSION_COOKIE_NAME);
  const logoutRes = await logoutSession(deps, logoutRawToken, '198.51.100.3');
  assert.equal(logoutRes.ok, true);
  assert.equal(logoutRes.revokedSessionId, loginLogout.body.session.id);
  assert.ok(logoutRes.cookies[0].includes('Max-Age=0'));
  assert.equal((await validateSessionToken(deps, logoutRawToken)).ok, false);
  assert.ok(state.auditLogs.some((l) => l.action === AUTH_AUDIT_ACTIONS.LOGOUT));
});

test('mocked HTTP router enforces Origin, pre-auth CSRF, session CSRF, and RBAC permission middleware', async () => {
  const validHash = await getValidTestHash();
  const user = makeUser({id: 'u-rbac', email: 'rbac@jonex.test', passwordHash: validHash});
  const {repo, state} = createMockRepository([user]);
  state.rolesByUserId.set(user.id, [{slug: 'doctor', name: 'Doctor'}]);
  state.permissionsByUserId.set(user.id, new Set(['appointments.read']));

  const deps: AuthServiceDeps = {
    repo,
    config: {sessionSecret: TEST_SECRET, appOriginEnv: TEST_ORIGIN},
  };

  const app = express();
  app.use(express.json());
  app.use('/api/auth', createAuthRouter(() => deps));
  app.get(
    '/api/test/allowed',
    requireAuthenticatedUser(() => deps),
    requirePermission('appointments.read', () => deps),
    (req: AuthenticatedRequest, res) => {
      res.status(200).json({ok: true, userId: req.auth?.user.id});
    },
  );
  app.get(
    '/api/test/denied',
    requireAuthenticatedUser(() => deps),
    requirePermission('users.manage', () => deps),
    (_req, res) => {
      res.status(200).json({ok: true});
    },
  );

  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', resolve));
  const {port} = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Unauthenticated protected route -> 401
    const unauthRes = await fetch(`${baseUrl}/api/test/allowed`);
    assert.equal(unauthRes.status, 401);

    // 2. Fetch pre-auth CSRF token + nonce cookie
    const csrfRes = await fetch(`${baseUrl}/api/auth/csrf`);
    assert.equal(csrfRes.status, 200);
    assert.equal(csrfRes.headers.get('cache-control'), 'no-store');
    const csrfBody = (await csrfRes.json()) as {csrfToken: string};
    const csrfSetCookies = csrfRes.headers.getSetCookie();
    const nonceValue = extractRawCookieValue(csrfSetCookies[0], PREAUTH_CSRF_COOKIE_NAME);
    assert.equal(csrfBody.csrfToken, derivePreAuthCsrfToken(nonceValue, TEST_SECRET));

    // 3. Reject missing Origin -> 403
    const missingOrigin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        [CSRF_HEADER_NAME]: csrfBody.csrfToken,
        Cookie: `${PREAUTH_CSRF_COOKIE_NAME}=${nonceValue}`,
      },
      body: JSON.stringify({email: user.email, password: TEST_PASSWORD}),
    });
    assert.equal(missingOrigin.status, 403);

    // 4. Reject cross-origin -> 403
    const crossOrigin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://evil.example',
        [CSRF_HEADER_NAME]: csrfBody.csrfToken,
        Cookie: `${PREAUTH_CSRF_COOKIE_NAME}=${nonceValue}`,
      },
      body: JSON.stringify({email: user.email, password: TEST_PASSWORD}),
    });
    assert.equal(crossOrigin.status, 403);

    // 5. Reject missing/invalid pre-auth CSRF token -> 403
    const badCsrf = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TEST_ORIGIN,
        [CSRF_HEADER_NAME]: 'wrong-token',
        Cookie: `${PREAUTH_CSRF_COOKIE_NAME}=${nonceValue}`,
      },
      body: JSON.stringify({email: user.email, password: TEST_PASSWORD}),
    });
    assert.equal(badCsrf.status, 403);

    // 6. Valid login with matching Origin + pre-auth CSRF -> 200
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: TEST_ORIGIN,
        [CSRF_HEADER_NAME]: csrfBody.csrfToken,
        Cookie: `${PREAUTH_CSRF_COOKIE_NAME}=${nonceValue}`,
      },
      body: JSON.stringify({email: user.email, password: TEST_PASSWORD}),
    });
    assert.equal(loginRes.status, 200);
    const loginBody = (await loginRes.json()) as {
      authenticated: boolean;
      csrfToken: string;
      session: {id: string};
    };
    const loginCookies = loginRes.headers.getSetCookie();
    const sessionSetCookie = loginCookies.find((c) => c.startsWith(`${PROD_SESSION_COOKIE_NAME}=`));
    assert.ok(sessionSetCookie);
    const sessionToken = extractRawCookieValue(sessionSetCookie, PROD_SESSION_COOKIE_NAME);

    // 7. GET /api/auth/session succeeds
    const sessionRes = await fetch(`${baseUrl}/api/auth/session`, {
      headers: {Cookie: `${PROD_SESSION_COOKIE_NAME}=${sessionToken}`},
    });
    assert.equal(sessionRes.status, 200);

    // 8. RBAC permission granted -> 200
    const allowedRes = await fetch(`${baseUrl}/api/test/allowed`, {
      headers: {Cookie: `${PROD_SESSION_COOKIE_NAME}=${sessionToken}`},
    });
    assert.equal(allowedRes.status, 200);

    // 9. RBAC permission denied -> 403 (even with spoofed role header) + audit event
    const deniedRes = await fetch(`${baseUrl}/api/test/denied`, {
      headers: {
        Cookie: `${PROD_SESSION_COOKIE_NAME}=${sessionToken}`,
        'X-Role': 'super_admin',
      },
    });
    assert.equal(deniedRes.status, 403);
    assert.ok(
      state.auditLogs.some(
        (l) =>
          l.action === AUTH_AUDIT_ACTIONS.AUTHORIZATION_DENIED &&
          l.entityId === 'users.manage',
      ),
    );

    // 10. Logout with missing session CSRF -> 403
    const logoutBadCsrf = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: {
        Origin: TEST_ORIGIN,
        Cookie: `${PROD_SESSION_COOKIE_NAME}=${sessionToken}`,
      },
    });
    assert.equal(logoutBadCsrf.status, 403);

    // 11. Logout with valid Origin + session-bound CSRF -> 200 and revokes session
    const logoutOk = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: {
        Origin: TEST_ORIGIN,
        [CSRF_HEADER_NAME]: loginBody.csrfToken,
        Cookie: `${PROD_SESSION_COOKIE_NAME}=${sessionToken}`,
      },
    });
    assert.equal(logoutOk.status, 200);
    const afterLogout = await fetch(`${baseUrl}/api/auth/session`, {
      headers: {Cookie: `${PROD_SESSION_COOKIE_NAME}=${sessionToken}`},
    });
    assert.equal(afterLogout.status, 401);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('audit logger sanitizes sensitive keys and uses parameterized append-only INSERT SQL', async () => {
  const sanitized = sanitizeAuditMetadata({
    reason: 'invalid_credentials',
    password: 'do-not-store',
    rawToken: 'secret-token',
    csrfToken: 'secret-csrf',
    passwordHash: 'scrypt$...',
    authorization: 'Bearer xyz',
    scopes: ['login_ip'],
    cookie: 'jnx=abc',
  });

  assert.deepEqual(sanitized, {
    reason: 'invalid_credentials',
    scopes: ['login_ip'],
  });

  let capturedSql = '';
  let capturedValues: readonly unknown[] = [];
  const executor: SqlQueryExecutor = {
    async query(text, values = []) {
      capturedSql = text;
      capturedValues = values;
      return {rows: []};
    },
  };

  await appendAuditLog(executor, {
    actorUserId: 'user-1',
    action: AUTH_AUDIT_ACTIONS.LOGIN_FAILED,
    entityType: 'auth',
    metadata: {reason: 'invalid_credentials', password: 'leaked'},
    ipAddress: '198.51.100.77',
  });

  assert.equal(capturedSql, INSERT_AUDIT_LOG_SQL);
  assert.equal(capturedSql.includes('UPDATE'), false);
  assert.equal(capturedSql.includes('DELETE'), false);
  assert.equal(String(capturedValues[4]).includes('leaked'), false);
});

test('runtime auth config fails closed when APP_ORIGIN or SESSION_SECRET is missing, wildcard, or non-HTTPS', () => {
  const missingOrigin = inspectAuthRuntimeConfig({
    SESSION_SECRET: TEST_SECRET,
    DATABASE_URL: 'postgresql://user:pass@host.neon.tech/neondb?sslmode=require',
  });
  assert.equal(missingOrigin.ok, false);
  assert.equal(missingOrigin.appOriginConfigured, false);
  assert.throws(() =>
    loadAuthRuntimeConfig({
      SESSION_SECRET: TEST_SECRET,
      DATABASE_URL: 'postgresql://user:pass@host.neon.tech/neondb?sslmode=require',
    }),
  );

  const wildcardOrigin = inspectAuthRuntimeConfig({
    SESSION_SECRET: TEST_SECRET,
    APP_ORIGIN: '*',
    DATABASE_URL: 'postgresql://user:pass@host.neon.tech/neondb?sslmode=require',
  });
  assert.equal(wildcardOrigin.ok, false);
  assert.equal(wildcardOrigin.appOriginValid, false);

  const httpOrigin = inspectAuthRuntimeConfig({
    SESSION_SECRET: TEST_SECRET,
    APP_ORIGIN: 'http://portal.jonexhospital.test',
    DATABASE_URL: 'postgresql://user:pass@host.neon.tech/neondb?sslmode=require',
  });
  assert.equal(httpOrigin.ok, false);

  const valid = inspectAuthRuntimeConfig({
    SESSION_SECRET: TEST_SECRET,
    APP_ORIGIN: TEST_ORIGIN,
    DATABASE_URL: 'postgresql://user:pass@host.neon.tech/neondb?sslmode=require',
  });
  assert.equal(valid.ok, true);
  assert.deepEqual(valid.issues, []);

  // Silence unused import lint note if needed
  assert.ok(generateOpaqueToken().rawToken.length >= 16);
});
