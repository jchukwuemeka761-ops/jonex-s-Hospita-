import {AUTH_AUDIT_ACTIONS} from './audit.ts';
import type {AuthRuntimeConfig} from './config.ts';
import {
  PREAUTH_CSRF_COOKIE_NAME,
  PROD_SESSION_COOKIE_NAME,
  SESSION_ABSOLUTE_TIMEOUT_MS,
  SESSION_IDLE_TIMEOUT_MS,
  serializeClearSessionCookie,
  serializePreAuthCsrfCookie,
  serializeSessionCookie,
} from './cookies.ts';
import {derivePreAuthCsrfToken, deriveSessionCsrfToken} from './csrf.ts';
import {
  PASSWORD_MAX_LENGTH,
  parseStoredPasswordHash,
  runDummyPasswordVerification,
  ScryptConcurrencyError,
  SYNTHETIC_LOCKED_PASSWORD_SENTINEL,
  verifyAccountPassword,
} from './password.ts';
import {
  AUTH_RATE_LIMIT_POLICIES,
  buildLoginRateLimitKeys,
  consumeRateLimitAtomic,
  normalizeEmail,
  resetRateLimitBucket,
} from './rate-limit.ts';
import type {
  AuthRepository,
  AuthUserRecord,
  RoleSummary,
  SessionAuthMethod,
} from './repository.ts';
import {generateOpaqueToken, hashToken} from './tokens.ts';

export const SESSION_TOUCH_INTERVAL_MS = 60 * 1000; // Refresh last_seen_at at most once per minute
export const GENERIC_LOGIN_ERROR_MESSAGE = 'Invalid email or password.';
export const MAX_EMAIL_LENGTH = 254;

export interface SafeStaffProfile {
  readonly id: string;
  readonly email: string;
  readonly firstName: string | null;
  readonly lastName: string | null;
  readonly jobTitle: string | null;
  readonly mustChangePassword: boolean;
  readonly mfaEnabled: boolean;
}

export interface SafeSessionInfo {
  readonly id: string;
  readonly createdAt: string;
  readonly lastSeenAt: string;
  readonly idleExpiresAt: string;
  readonly expiresAt: string;
  readonly authMethod: SessionAuthMethod;
}

export interface AuthenticatedContext {
  readonly user: SafeStaffProfile;
  readonly roles: readonly RoleSummary[];
  readonly permissions: readonly string[];
  readonly session: SafeSessionInfo;
  readonly csrfToken: string;
}

export interface AuthServiceDeps {
  readonly repo: AuthRepository;
  readonly config: Pick<AuthRuntimeConfig, 'sessionSecret' | 'appOriginEnv'>;
  readonly now?: () => Date;
}

export type LoginResult =
  | {
      readonly ok: true;
      readonly status: 200;
      readonly cookies: readonly string[];
      readonly body: {
        readonly authenticated: true;
        readonly user: SafeStaffProfile;
        readonly roles: readonly RoleSummary[];
        readonly permissions: readonly string[];
        readonly session: SafeSessionInfo;
        readonly csrfToken: string;
      };
    }
  | {
      readonly ok: false;
      readonly status: 400 | 401 | 429 | 503;
      readonly retryAfterSeconds?: number;
      readonly cookies?: readonly string[];
      readonly body: {readonly error: string};
    };

export type SessionValidationResult =
  | {readonly ok: true; readonly context: AuthenticatedContext}
  | {
      readonly ok: false;
      readonly reason:
        | 'missing_session'
        | 'invalid_session'
        | 'revoked'
        | 'expired_idle'
        | 'expired_absolute'
        | 'account_ineligible';
    };

export interface LogoutResult {
  readonly ok: true;
  readonly cookies: readonly string[];
  readonly revokedSessionId: string | null;
}

function toSafeUserProfile(user: AuthUserRecord): SafeStaffProfile {
  return {
    id: user.id,
    email: user.email,
    firstName: user.firstName,
    lastName: user.lastName,
    jobTitle: user.jobTitle,
    mustChangePassword: user.mustChangePassword,
    mfaEnabled: user.mfaEnabled,
  };
}

function classifyIneligibleAccount(user: AuthUserRecord, now: Date): string {
  if (user.isSynthetic) {
    return 'account_synthetic';
  }
  if (!user.isActive) {
    return 'account_inactive';
  }
  if (user.lockedUntil && user.lockedUntil.getTime() > now.getTime()) {
    return 'account_temporarily_locked';
  }
  if (!user.passwordHash) {
    return 'account_missing_hash';
  }
  if (
    user.passwordHash === SYNTHETIC_LOCKED_PASSWORD_SENTINEL ||
    user.passwordHash.startsWith('!')
  ) {
    return 'account_locked_sentinel';
  }
  if (!parseStoredPasswordHash(user.passwordHash)) {
    return 'account_malformed_hash';
  }
  return 'invalid_credentials';
}

function clearPreAuthCsrfCookie(): string {
  return serializeClearSessionCookie({name: PREAUTH_CSRF_COOKIE_NAME});
}

/**
 * Generates a fresh pre-authentication CSRF nonce cookie and its HMAC-bound token.
 */
export function issuePreAuthCsrf(sessionSecret: string): {
  readonly cookieHeader: string;
  readonly csrfToken: string;
} {
  const noncePair = generateOpaqueToken();
  const csrfToken = derivePreAuthCsrfToken(noncePair.rawToken, sessionSecret);
  const cookieHeader = serializePreAuthCsrfCookie(noncePair.rawToken);
  return {cookieHeader, csrfToken};
}

/**
 * Authenticates a staff member with strict email normalization, multi-dimensional
 * durable rate limiting, bounded scrypt verification, synthetic/locked/inactive rejection,
 * session rotation, and append-only audit logging.
 */
export async function authenticateStaffLogin(
  deps: AuthServiceDeps,
  input: {
    readonly email: unknown;
    readonly password: unknown;
    readonly ipAddress: string;
    readonly userAgent: string | null;
    readonly existingSessionToken?: string | null;
  },
): Promise<LoginResult> {
  const now = deps.now ? deps.now() : new Date();
  const ipAddress = input.ipAddress.trim() || 'unknown';

  if (typeof input.email !== 'string' || typeof input.password !== 'string') {
    return {
      ok: false,
      status: 400,
      body: {error: 'Email and password are required.'},
    };
  }

  const normalizedEmail = normalizeEmail(input.email);
  if (
    !normalizedEmail ||
    normalizedEmail.length > MAX_EMAIL_LENGTH ||
    !normalizedEmail.includes('@') ||
    input.password.length === 0 ||
    input.password.length > PASSWORD_MAX_LENGTH
  ) {
    return {
      ok: false,
      status: 401,
      body: {error: GENERIC_LOGIN_ERROR_MESSAGE},
    };
  }

  // Enforce multi-dimensional durable rate limits BEFORE running expensive scrypt work.
  const rlKeys = buildLoginRateLimitKeys(ipAddress, normalizedEmail, deps.config.sessionSecret);
  const [ipDecision, ipAccountDecision, accountDecision] = await Promise.all([
    consumeRateLimitAtomic(deps.repo.executor, rlKeys.ipKey, AUTH_RATE_LIMIT_POLICIES.login_ip, now),
    consumeRateLimitAtomic(
      deps.repo.executor,
      rlKeys.ipAccountKey,
      AUTH_RATE_LIMIT_POLICIES.login_ip_account,
      now,
    ),
    consumeRateLimitAtomic(
      deps.repo.executor,
      rlKeys.accountKey,
      AUTH_RATE_LIMIT_POLICIES.login_account,
      now,
    ),
  ]);

  const blockedScopes: string[] = [];
  let maxRetryAfter = 0;
  if (!ipDecision.allowed) {
    blockedScopes.push('login_ip');
    maxRetryAfter = Math.max(maxRetryAfter, ipDecision.retryAfterSeconds);
  }
  if (!ipAccountDecision.allowed) {
    blockedScopes.push('login_ip_account');
    maxRetryAfter = Math.max(maxRetryAfter, ipAccountDecision.retryAfterSeconds);
  }
  if (!accountDecision.allowed) {
    blockedScopes.push('login_account');
    maxRetryAfter = Math.max(maxRetryAfter, accountDecision.retryAfterSeconds);
  }

  if (blockedScopes.length > 0) {
    await deps.repo.appendAuditLog({
      actorUserId: null,
      action: AUTH_AUDIT_ACTIONS.LOGIN_RATE_LIMITED,
      entityType: 'auth',
      metadata: {scopes: blockedScopes},
      ipAddress,
    });
    return {
      ok: false,
      status: 429,
      retryAfterSeconds: Math.max(1, maxRetryAfter),
      body: {error: 'Too many sign-in attempts. Please wait before trying again.'},
    };
  }

  const user = await deps.repo.findUserByNormalizedEmail(normalizedEmail);
  const isTemporarilyLocked =
    Boolean(user?.lockedUntil) && (user?.lockedUntil?.getTime() ?? 0) > now.getTime();

  let passwordValid = false;
  let failureReason = 'invalid_credentials';

  try {
    if (!user) {
      failureReason = 'account_not_found';
      await runDummyPasswordVerification(input.password);
    } else if (isTemporarilyLocked) {
      failureReason = 'account_temporarily_locked';
      await runDummyPasswordVerification(input.password);
    } else {
      passwordValid = await verifyAccountPassword(input.password, {
        passwordHash: user.passwordHash,
        isSynthetic: user.isSynthetic,
        isActive: user.isActive,
      });
      if (!passwordValid) {
        failureReason = classifyIneligibleAccount(user, now);
      }
    }
  } catch (err) {
    if (err instanceof ScryptConcurrencyError) {
      return {
        ok: false,
        status: 503,
        retryAfterSeconds: 2,
        body: {error: err.message},
      };
    }
    throw err;
  }

  if (!user || !passwordValid) {
    if (user && failureReason === 'invalid_credentials') {
      await deps.repo.recordFailedLoginAttempt(user.id, now);
    }
    await deps.repo.appendAuditLog({
      actorUserId: user && !user.isSynthetic ? user.id : null,
      action: AUTH_AUDIT_ACTIONS.LOGIN_FAILED,
      entityType: 'auth',
      entityId: user ? user.id : null,
      metadata: {reason: failureReason},
      ipAddress,
    });
    return {
      ok: false,
      status: 401,
      body: {error: GENERIC_LOGIN_ERROR_MESSAGE},
    };
  }

  // Rotate any prior session presented by the client to prevent session fixation.
  if (input.existingSessionToken && input.existingSessionToken.trim().length > 0) {
    const oldTokenHash = hashToken(input.existingSessionToken.trim());
    const revoked = await deps.repo.revokeSessionByTokenHash(oldTokenHash, now);
    if (revoked?.newlyRevoked) {
      await deps.repo.appendAuditLog({
        actorUserId: revoked.userId,
        action: AUTH_AUDIT_ACTIONS.SESSION_REVOKED,
        entityType: 'session',
        entityId: revoked.id,
        metadata: {reason: 'session_rotation_on_login'},
        ipAddress,
      });
    }
  }

  const sessionTokenPair = generateOpaqueToken();
  const expiresAt = new Date(now.getTime() + SESSION_ABSOLUTE_TIMEOUT_MS);
  const createdSession = await deps.repo.createSession({
    userId: user.id,
    tokenHash: sessionTokenPair.tokenHash,
    expiresAt,
    lastSeenAt: now,
    ipAddress,
    userAgent: input.userAgent,
    authMethod: 'password',
  });

  await Promise.all([
    deps.repo.recordSuccessfulLogin(user.id, now),
    resetRateLimitBucket(deps.repo.executor, rlKeys.ipAccountKey),
  ]);

  const {roles, permissions} = await deps.repo.getUserRolesAndPermissions(user.id);
  const csrfToken = deriveSessionCsrfToken(createdSession.id, deps.config.sessionSecret);

  await deps.repo.appendAuditLog({
    actorUserId: user.id,
    action: AUTH_AUDIT_ACTIONS.LOGIN_SUCCEEDED,
    entityType: 'session',
    entityId: createdSession.id,
    metadata: {authMethod: createdSession.authMethod},
    ipAddress,
  });

  const sessionInfo: SafeSessionInfo = {
    id: createdSession.id,
    createdAt: createdSession.createdAt.toISOString(),
    lastSeenAt: createdSession.lastSeenAt.toISOString(),
    idleExpiresAt: new Date(createdSession.lastSeenAt.getTime() + SESSION_IDLE_TIMEOUT_MS).toISOString(),
    expiresAt: createdSession.expiresAt.toISOString(),
    authMethod: createdSession.authMethod,
  };

  const sessionCookie = serializeSessionCookie(sessionTokenPair.rawToken, {
    name: PROD_SESSION_COOKIE_NAME,
    maxAgeSeconds: Math.floor(SESSION_ABSOLUTE_TIMEOUT_MS / 1000),
    path: '/',
    secure: true,
    sameSite: 'Lax',
  });

  return {
    ok: true,
    status: 200,
    cookies: [sessionCookie, clearPreAuthCsrfCookie()],
    body: {
      authenticated: true,
      user: toSafeUserProfile(user),
      roles,
      permissions,
      session: sessionInfo,
      csrfToken,
    },
  };
}

/**
 * Validates an opaque session token against PostgreSQL, enforcing revocation,
 * account eligibility (active + non-synthetic), 30-minute idle timeout, and 12-hour absolute timeout.
 */
export async function validateSessionToken(
  deps: AuthServiceDeps,
  rawToken: string | undefined | null,
  ipAddress: string | null = null,
): Promise<SessionValidationResult> {
  if (!rawToken || typeof rawToken !== 'string' || rawToken.trim().length < 16) {
    return {ok: false, reason: 'missing_session'};
  }

  const now = deps.now ? deps.now() : new Date();
  const tokenHash = hashToken(rawToken.trim());
  const record = await deps.repo.findSessionWithUserByTokenHash(tokenHash);
  if (!record) {
    return {ok: false, reason: 'invalid_session'};
  }

  const {session, user} = record;
  if (session.revokedAt !== null) {
    return {ok: false, reason: 'revoked'};
  }

  if (!user.isActive || user.isSynthetic) {
    const revoked = await deps.repo.revokeSessionById(session.id, now);
    if (revoked?.newlyRevoked) {
      await deps.repo.appendAuditLog({
        actorUserId: user.isSynthetic ? null : user.id,
        action: AUTH_AUDIT_ACTIONS.SESSION_REVOKED,
        entityType: 'session',
        entityId: session.id,
        metadata: {reason: 'account_ineligible'},
        ipAddress,
      });
    }
    return {ok: false, reason: 'account_ineligible'};
  }

  const absoluteCapMs = Math.min(
    session.expiresAt.getTime(),
    session.createdAt.getTime() + SESSION_ABSOLUTE_TIMEOUT_MS,
  );
  if (now.getTime() >= absoluteCapMs) {
    const revoked = await deps.repo.revokeSessionById(session.id, now);
    if (revoked?.newlyRevoked) {
      await deps.repo.appendAuditLog({
        actorUserId: user.id,
        action: AUTH_AUDIT_ACTIONS.SESSION_REVOKED,
        entityType: 'session',
        entityId: session.id,
        metadata: {reason: 'absolute_timeout'},
        ipAddress,
      });
    }
    return {ok: false, reason: 'expired_absolute'};
  }

  const idleElapsedMs = now.getTime() - session.lastSeenAt.getTime();
  if (idleElapsedMs >= SESSION_IDLE_TIMEOUT_MS) {
    const revoked = await deps.repo.revokeSessionById(session.id, now);
    if (revoked?.newlyRevoked) {
      await deps.repo.appendAuditLog({
        actorUserId: user.id,
        action: AUTH_AUDIT_ACTIONS.SESSION_REVOKED,
        entityType: 'session',
        entityId: session.id,
        metadata: {reason: 'idle_timeout'},
        ipAddress,
      });
    }
    return {ok: false, reason: 'expired_idle'};
  }

  let effectiveLastSeen = session.lastSeenAt;
  if (idleElapsedMs >= SESSION_TOUCH_INTERVAL_MS) {
    await deps.repo.touchSessionLastSeen(session.id, now);
    effectiveLastSeen = now;
  }

  const {roles, permissions} = await deps.repo.getUserRolesAndPermissions(user.id);
  const csrfToken = deriveSessionCsrfToken(session.id, deps.config.sessionSecret);
  const effectiveIdleExpiresMs = Math.min(
    effectiveLastSeen.getTime() + SESSION_IDLE_TIMEOUT_MS,
    absoluteCapMs,
  );

  return {
    ok: true,
    context: {
      user: toSafeUserProfile(user),
      roles,
      permissions,
      session: {
        id: session.id,
        createdAt: session.createdAt.toISOString(),
        lastSeenAt: effectiveLastSeen.toISOString(),
        idleExpiresAt: new Date(effectiveIdleExpiresMs).toISOString(),
        expiresAt: new Date(absoluteCapMs).toISOString(),
        authMethod: session.authMethod,
      },
      csrfToken,
    },
  };
}

/**
 * Revokes the current server-side session (if present), clears the authentication cookie,
 * and records the logout / session-revocation audit events.
 */
export async function logoutSession(
  deps: AuthServiceDeps,
  rawToken: string | undefined | null,
  ipAddress: string | null = null,
): Promise<LogoutResult> {
  const now = deps.now ? deps.now() : new Date();
  const clearCookies = [
    serializeClearSessionCookie({name: PROD_SESSION_COOKIE_NAME}),
    clearPreAuthCsrfCookie(),
  ];

  let revokedSessionId: string | null = null;
  let actorUserId: string | null = null;

  if (rawToken && typeof rawToken === 'string' && rawToken.trim().length >= 16) {
    const tokenHash = hashToken(rawToken.trim());
    const revoked = await deps.repo.revokeSessionByTokenHash(tokenHash, now);
    if (revoked) {
      revokedSessionId = revoked.id;
      actorUserId = revoked.userId;
      if (revoked.newlyRevoked) {
        await deps.repo.appendAuditLog({
          actorUserId: revoked.userId,
          action: AUTH_AUDIT_ACTIONS.SESSION_REVOKED,
          entityType: 'session',
          entityId: revoked.id,
          metadata: {reason: 'user_logout'},
          ipAddress,
        });
      }
    }
  }

  await deps.repo.appendAuditLog({
    actorUserId,
    action: AUTH_AUDIT_ACTIONS.LOGOUT,
    entityType: 'session',
    entityId: revokedSessionId,
    metadata: {hadActiveSession: revokedSessionId !== null},
    ipAddress,
  });

  return {
    ok: true,
    cookies: clearCookies,
    revokedSessionId,
  };
}
