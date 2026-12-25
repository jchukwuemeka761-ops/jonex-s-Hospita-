import {assertSafeDevelopmentTarget, inspectDatabaseUrl} from '../db/target-guard.ts';
import {AUTH_AUDIT_ACTIONS} from './audit.ts';
import type {BootstrapRateLimiter} from './bootstrap-rate-limit.ts';
import {
  BootstrapConflictError,
  INITIAL_SUPER_ADMIN_KEY,
  SUPER_ADMIN_ROLE_SLUG,
  type BootstrapRepository,
} from './bootstrap-repository.ts';
import {hashPassword, ScryptConcurrencyError, validatePasswordPolicy} from './password.ts';
import {normalizeEmail} from './rate-limit.ts';
import {hashToken, verifyTokenHash} from './tokens.ts';

export const MAX_BOOTSTRAP_EMAIL_LENGTH = 254;
export const MAX_BOOTSTRAP_NAME_LENGTH = 100;
export const MAX_BOOTSTRAP_TITLE_LENGTH = 120;
export const MAX_BOOTSTRAP_TOKEN_INPUT_LENGTH = 256;
export const DEFAULT_ADMIN_JOB_TITLE = 'Super Administrator';

const BOOTSTRAP_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43,128}$/; // >= 256 bits base64url entropy
const BASIC_EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const EXPLICIT_TLS_MODES = new Set(['require', 'verify-ca', 'verify-full']);

const RESERVED_OR_SYNTHETIC_TLDS: readonly string[] = [
  '.invalid',
  '.example',
  '.test',
  '.localhost',
];

const RESERVED_DOMAINS: readonly string[] = [
  'example.com',
  'example.org',
  'example.net',
];

/**
 * Strictly development-only bootstrap target environment.
 * Contains NO production override flag — any non-development environment is unconditionally rejected.
 */
export interface BootstrapTargetEnv {
  readonly databaseUrl: string;
  readonly appEnv: string;
  readonly nodeEnv: string;
  readonly expectedDevDbName: string;
  readonly expectedDevFingerprint: string;
}

export interface BootstrapServiceDeps {
  readonly repo: BootstrapRepository;
  readonly rateLimiter: BootstrapRateLimiter;
  readonly sessionSecret: string;
  readonly appOriginEnv: string;
  readonly targetEnv: BootstrapTargetEnv;
  readonly now?: () => Date;
}

export interface BootstrapAdminInput {
  readonly bootstrapToken: unknown;
  readonly email: unknown;
  readonly password: unknown;
  readonly firstName: unknown;
  readonly lastName: unknown;
  readonly jobTitle?: unknown;
  readonly ipAddress: string;
}

export type BootstrapAdminResult =
  | {
      readonly ok: true;
      readonly status: 201;
      readonly body: {
        readonly bootstrapped: true;
        readonly user: {
          readonly id: string;
          readonly email: string;
          readonly firstName: string;
          readonly lastName: string;
          readonly jobTitle: string;
          readonly role: 'super_admin';
          readonly mustChangePassword: false;
          readonly mfaEnabled: false;
        };
        readonly mfaEnrollmentRequired: true;
        readonly restrictedUntilMfa: true;
        readonly allowedOperationsBeforeMfa: readonly string[];
        readonly message: string;
      };
    }
  | {
      readonly ok: false;
      readonly status: 400 | 403 | 409 | 429 | 503;
      readonly retryAfterSeconds?: number;
      readonly body: {readonly error: string};
    };

export const GENERIC_BOOTSTRAP_DENIED_MESSAGE =
  'Initial administrator bootstrap is not available or the provided token is invalid.';

export const BOOTSTRAP_DEV_ONLY_MESSAGE =
  'Administrator bootstrap is strictly limited to verified development environments.';

/**
 * Validates that a candidate administrator email is well-formed and does not use
 * synthetic or RFC 2606 reserved domains.
 */
export function validateBootstrapEmail(
  rawEmail: unknown,
): {readonly ok: true; readonly normalizedEmail: string} | {readonly ok: false; readonly reason: string; readonly message: string} {
  if (typeof rawEmail !== 'string') {
    return {ok: false, reason: 'invalid_email', message: 'A valid hospital administrator email is required.'};
  }
  const normalized = normalizeEmail(rawEmail);
  if (
    !normalized ||
    normalized.length > MAX_BOOTSTRAP_EMAIL_LENGTH ||
    !BASIC_EMAIL_PATTERN.test(normalized)
  ) {
    return {ok: false, reason: 'invalid_email', message: 'A valid hospital administrator email is required.'};
  }

  const atIndex = normalized.lastIndexOf('@');
  const domain = normalized.slice(atIndex + 1);
  if (
    domain.includes('synthetic.') ||
    RESERVED_OR_SYNTHETIC_TLDS.some((suffix) => domain.endsWith(suffix)) ||
    RESERVED_DOMAINS.some((reserved) => domain === reserved || domain.endsWith(`.${reserved}`))
  ) {
    return {
      ok: false,
      reason: 'synthetic_domain_rejected',
      message: 'Synthetic or reserved email domains cannot be used for the administrator account.',
    };
  }

  return {ok: true, normalizedEmail: normalized};
}

function validateTextField(
  raw: unknown,
  label: string,
  maxLength: number,
  required: boolean,
): {readonly ok: true; readonly value: string} | {readonly ok: false; readonly message: string} {
  if (raw === undefined || raw === null || (typeof raw === 'string' && raw.trim().length === 0)) {
    if (!required) {
      return {ok: true, value: ''};
    }
    return {ok: false, message: `${label} is required.`};
  }
  if (typeof raw !== 'string') {
    return {ok: false, message: `${label} must be text.`};
  }
  const trimmed = raw.trim();
  if (trimmed.length > maxLength) {
    return {ok: false, message: `${label} must be at most ${maxLength} characters.`};
  }
  return {ok: true, value: trimmed};
}

/**
 * Enforces absolute development-only isolation with ZERO bypass flags.
 * Requires:
 * - APP_ENV === 'development'
 * - NODE_ENV === 'development'
 * - Non-empty EXPECTED_DEV_DB_NAME matching the database name exactly
 * - Valid 12-hex EXPECTED_DEV_DB_FINGERPRINT matching the Neon endpoint fingerprint exactly
 * - Explicit TLS sslmode ('require', 'verify-ca', or 'verify-full')
 * - Valid Neon host with no production-looking host/database name (via assertSafeDevelopmentTarget)
 */
export function assertStrictBootstrapDevelopmentEnvironment(
  targetEnv: BootstrapTargetEnv,
): {readonly ok: true; readonly environment: 'development'} | {readonly ok: false; readonly message: string} {
  const appEnv = targetEnv.appEnv.trim().toLowerCase();
  const nodeEnv = targetEnv.nodeEnv.trim().toLowerCase();

  if (appEnv !== 'development' || nodeEnv !== 'development') {
    return {ok: false, message: BOOTSTRAP_DEV_ONLY_MESSAGE};
  }

  const expectedDbName = targetEnv.expectedDevDbName.trim();
  if (!expectedDbName) {
    return {
      ok: false,
      message: 'EXPECTED_DEV_DB_NAME is required for administrator bootstrap.',
    };
  }

  const info = inspectDatabaseUrl(targetEnv.databaseUrl);
  if (!info.configured || !info.validUrl) {
    return {
      ok: false,
      message: 'Database target safety validation failed for administrator bootstrap.',
    };
  }

  const sslMode = info.sslMode.trim().toLowerCase();
  if (!EXPLICIT_TLS_MODES.has(sslMode)) {
    return {
      ok: false,
      message: 'Explicit TLS encryption (sslmode=require, verify-ca, or verify-full) is required.',
    };
  }

  try {
    assertSafeDevelopmentTarget(targetEnv.databaseUrl, {
      appEnv,
      nodeEnv,
      expectedDevDbName: expectedDbName,
      expectedDevFingerprint: targetEnv.expectedDevFingerprint.trim(),
    });
    return {ok: true, environment: 'development'};
  } catch {
    return {
      ok: false,
      message: 'Database target safety validation failed for administrator bootstrap.',
    };
  }
}

async function appendFailureAuditSafe(
  repo: BootstrapRepository,
  metadata: Readonly<Record<string, unknown>>,
  ipAddress: string,
  action:
    | typeof AUTH_AUDIT_ACTIONS.BOOTSTRAP_FAILED
    | typeof AUTH_AUDIT_ACTIONS.BOOTSTRAP_RATE_LIMITED
    | typeof AUTH_AUDIT_ACTIONS.BOOTSTRAP_REJECTED_CLOSED = AUTH_AUDIT_ACTIONS.BOOTSTRAP_FAILED,
): Promise<void> {
  try {
    await repo.appendAuditLog({
      actorUserId: null,
      action,
      entityType: 'system_initialization',
      entityId: INITIAL_SUPER_ADMIN_KEY,
      metadata,
      ipAddress,
    });
  } catch {
    // Best-effort audit write must never mask the primary error response.
  }
}

/**
 * Executes the guarded, one-time, development-only Super Administrator bootstrap flow.
 * - Strictly refuses production, staging, missing, or mismatched database targets BEFORE rate limiting or DB access.
 * - Enforces persistent PostgreSQL-backed IP-first rate limiting before password hashing or token lookup.
 * - Does NOT reset IP throttling on success.
 * - Checks permanent closure (system_initialization singleton & non-synthetic super_admin).
 * - Accepts only >=256-bit base64url CSPRNG tokens matched by SHA-256 hash using PostgreSQL now().
 * - Validates NFKC-normalized password against policy and personal identifiers; hashes with bounded scrypt.
 * - Executes atomic creation + role assignment + singleton lock + audit insert in ONE transaction.
 * - Never returns or logs raw tokens, hashes, passwords, cookies, or secrets.
 */
export async function executeAdminBootstrap(
  deps: BootstrapServiceDeps,
  input: BootstrapAdminInput,
): Promise<BootstrapAdminResult> {
  const now = deps.now ? deps.now() : new Date();
  const ipAddress = input.ipAddress.trim() || 'unknown';

  // 1. Absolute development-only target validation BEFORE rate limiting or any database access.
  const envCheck = assertStrictBootstrapDevelopmentEnvironment(deps.targetEnv);
  if (!envCheck.ok) {
    return {
      ok: false,
      status: 403,
      body: {error: envCheck.message},
    };
  }

  // 2. Bound token input length before computing a non-reversible fingerprint for rate limiting.
  const rawToken = typeof input.bootstrapToken === 'string' ? input.bootstrapToken.trim() : '';
  const tokenFingerprint =
    rawToken.length === 0
      ? 'missing-token'
      : rawToken.length > MAX_BOOTSTRAP_TOKEN_INPUT_LENGTH
        ? 'oversized-token'
        : hashToken(rawToken);

  // Persistent PostgreSQL-backed limiter checks bootstrap_ip FIRST and does not burn bootstrap_token when blocked.
  const rlResult = await deps.rateLimiter.consume(ipAddress, tokenFingerprint, deps.sessionSecret);
  if (!rlResult.allowed) {
    await appendFailureAuditSafe(
      deps.repo,
      {scopes: [...rlResult.blockedScopes]},
      ipAddress,
      AUTH_AUDIT_ACTIONS.BOOTSTRAP_RATE_LIMITED,
    );
    return {
      ok: false,
      status: 429,
      retryAfterSeconds: Math.max(1, rlResult.retryAfterSeconds),
      body: {error: 'Too many bootstrap attempts. Please wait before trying again.'},
    };
  }

  // 3. Permanent closure check: reject immediately once initialized (no scrypt work performed).
  const alreadyInitialized = await deps.repo.isSystemInitialized();
  if (alreadyInitialized) {
    await appendFailureAuditSafe(
      deps.repo,
      {reason: 'already_initialized'},
      ipAddress,
      AUTH_AUDIT_ACTIONS.BOOTSTRAP_REJECTED_CLOSED,
    );
    return {
      ok: false,
      status: 403,
      body: {error: GENERIC_BOOTSTRAP_DENIED_MESSAGE},
    };
  }

  // 4. Validate token format and lookup hashed token record.
  if (!BOOTSTRAP_TOKEN_PATTERN.test(rawToken)) {
    await appendFailureAuditSafe(deps.repo, {reason: 'invalid_token_format'}, ipAddress);
    return {
      ok: false,
      status: 403,
      body: {error: GENERIC_BOOTSTRAP_DENIED_MESSAGE},
    };
  }

  const candidateHash = hashToken(rawToken);
  const tokenRecord = await deps.repo.findBootstrapTokenByHash(candidateHash);
  if (!tokenRecord || !verifyTokenHash(rawToken, tokenRecord.tokenHash)) {
    await appendFailureAuditSafe(deps.repo, {reason: 'invalid_token'}, ipAddress);
    return {
      ok: false,
      status: 403,
      body: {error: GENERIC_BOOTSTRAP_DENIED_MESSAGE},
    };
  }

  if (tokenRecord.environment !== 'development') {
    await appendFailureAuditSafe(
      deps.repo,
      {reason: 'token_environment_mismatch', bootstrapRecordId: tokenRecord.id},
      ipAddress,
    );
    return {
      ok: false,
      status: 403,
      body: {error: GENERIC_BOOTSTRAP_DENIED_MESSAGE},
    };
  }

  if (tokenRecord.consumedAt !== null) {
    await appendFailureAuditSafe(
      deps.repo,
      {reason: 'already_consumed', bootstrapRecordId: tokenRecord.id},
      ipAddress,
    );
    return {
      ok: false,
      status: 403,
      body: {error: GENERIC_BOOTSTRAP_DENIED_MESSAGE},
    };
  }

  // Prefer PostgreSQL now() comparison (isExpired) when provided by repository; fallback to injected clock for simple mocks.
  const isExpired =
    tokenRecord.isExpired !== undefined
      ? tokenRecord.isExpired
      : tokenRecord.expiresAt.getTime() <= now.getTime();
  if (isExpired) {
    await appendFailureAuditSafe(
      deps.repo,
      {reason: 'expired_token', bootstrapRecordId: tokenRecord.id},
      ipAddress,
    );
    return {
      ok: false,
      status: 403,
      body: {error: GENERIC_BOOTSTRAP_DENIED_MESSAGE},
    };
  }

  // 5. Validate email, name fields, and NFKC-normalized password (including personal-identifier checks).
  const emailCheck = validateBootstrapEmail(input.email);
  if (!emailCheck.ok) {
    await appendFailureAuditSafe(
      deps.repo,
      {reason: emailCheck.reason, bootstrapRecordId: tokenRecord.id},
      ipAddress,
    );
    return {
      ok: false,
      status: 400,
      body: {error: emailCheck.message},
    };
  }

  const firstNameCheck = validateTextField(input.firstName, 'First name', MAX_BOOTSTRAP_NAME_LENGTH, true);
  if (!firstNameCheck.ok) {
    return {ok: false, status: 400, body: {error: firstNameCheck.message}};
  }
  const lastNameCheck = validateTextField(input.lastName, 'Last name', MAX_BOOTSTRAP_NAME_LENGTH, true);
  if (!lastNameCheck.ok) {
    return {ok: false, status: 400, body: {error: lastNameCheck.message}};
  }
  const titleCheck = validateTextField(input.jobTitle, 'Job title', MAX_BOOTSTRAP_TITLE_LENGTH, false);
  if (!titleCheck.ok) {
    return {ok: false, status: 400, body: {error: titleCheck.message}};
  }

  const passwordPolicy = validatePasswordPolicy(input.password, {
    email: emailCheck.normalizedEmail,
    firstName: firstNameCheck.value,
    lastName: lastNameCheck.value,
  });
  if (!passwordPolicy.ok) {
    await appendFailureAuditSafe(
      deps.repo,
      {reason: 'policy_rejected', bootstrapRecordId: tokenRecord.id},
      ipAddress,
    );
    return {
      ok: false,
      status: 400,
      body: {error: passwordPolicy.errors[0] ?? 'Password does not meet security requirements.'},
    };
  }

  // 6. Reject duplicate case-insensitive email before running expensive scrypt.
  const existingUser = await deps.repo.findUserByNormalizedEmail(emailCheck.normalizedEmail);
  if (existingUser) {
    await appendFailureAuditSafe(
      deps.repo,
      {reason: 'duplicate_email', bootstrapRecordId: tokenRecord.id},
      ipAddress,
    );
    return {
      ok: false,
      status: 409,
      body: {error: 'An account with this email address already exists.'},
    };
  }

  // 7. Hash password with bounded OWASP scrypt.
  let passwordHash: string;
  try {
    passwordHash = await hashPassword(input.password as string);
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

  // 8. Execute atomic database transaction (singleton lock + user + staff_profile + super_admin + consume + audit).
  //    Never reset IP throttling on success — preserve defense-in-depth history until natural window expiry.
  try {
    const created = await deps.repo.executeAtomicAdminBootstrap({
      tokenId: tokenRecord.id,
      tokenHash: tokenRecord.tokenHash,
      environment: 'development',
      email: emailCheck.normalizedEmail,
      passwordHash,
      firstName: firstNameCheck.value,
      lastName: lastNameCheck.value,
      jobTitle: titleCheck.value || DEFAULT_ADMIN_JOB_TITLE,
      now,
      ipAddress,
    });

    return {
      ok: true,
      status: 201,
      body: {
        bootstrapped: true,
        user: {
          id: created.userId,
          email: created.email,
          firstName: firstNameCheck.value,
          lastName: lastNameCheck.value,
          jobTitle: titleCheck.value || DEFAULT_ADMIN_JOB_TITLE,
          role: SUPER_ADMIN_ROLE_SLUG,
          mustChangePassword: false,
          mfaEnabled: false,
        },
        mfaEnrollmentRequired: true,
        restrictedUntilMfa: true,
        allowedOperationsBeforeMfa: [
          '/api/auth/session',
          '/api/auth/logout',
          '/api/auth/mfa/enroll/* (Phase 3D — not yet implemented)',
        ],
        message:
          'Initial Super Administrator account created and bootstrap is now permanently closed. Administrative and clinical permissions remain restricted until Phase 3D MFA is enrolled and verified.',
      },
    };
  } catch (err) {
    if (err instanceof BootstrapConflictError) {
      if (err.code === 'DUPLICATE_EMAIL') {
        await appendFailureAuditSafe(
          deps.repo,
          {reason: 'duplicate_email_conflict', bootstrapRecordId: tokenRecord.id},
          ipAddress,
        );
        return {
          ok: false,
          status: 409,
          body: {error: 'An account with this email address already exists.'},
        };
      }

      await appendFailureAuditSafe(
        deps.repo,
        {reason: err.code.toLowerCase(), bootstrapRecordId: tokenRecord.id},
        ipAddress,
        err.code === 'ALREADY_INITIALIZED'
          ? AUTH_AUDIT_ACTIONS.BOOTSTRAP_REJECTED_CLOSED
          : AUTH_AUDIT_ACTIONS.BOOTSTRAP_FAILED,
      );
      return {
        ok: false,
        status: 403,
        body: {error: GENERIC_BOOTSTRAP_DENIED_MESSAGE},
      };
    }

    // Unexpected transaction error: emit sanitized failure audit event without exposing internals.
    await appendFailureAuditSafe(
      deps.repo,
      {reason: 'unexpected_transaction_error', bootstrapRecordId: tokenRecord.id},
      ipAddress,
    );
    throw err;
  }
}
