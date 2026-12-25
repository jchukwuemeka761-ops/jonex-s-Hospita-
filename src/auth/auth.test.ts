import assert from 'node:assert/strict';
import test from 'node:test';
import {
  parseCookieHeader,
  PREAUTH_CSRF_COOKIE_NAME,
  PROD_SESSION_COOKIE_NAME,
  serializeClearSessionCookie,
  serializePreAuthCsrfCookie,
  serializeSessionCookie,
} from './cookies.ts';
import {
  derivePreAuthCsrfToken,
  deriveSessionCsrfToken,
  isStateChangingMethod,
  parseAllowedOrigins,
  validateRequestOrigin,
  verifyPreAuthCsrfToken,
  verifySessionCsrfToken,
} from './csrf.ts';
import {
  estimateScryptMemoryBytes,
  hashPassword,
  needsPasswordRehash,
  parseStoredPasswordHash,
  SCRYPT_MAXMEM_BYTES,
  SCRYPT_N,
  SCRYPT_P,
  SCRYPT_R,
  SYNTHETIC_LOCKED_PASSWORD_SENTINEL,
  validatePasswordPolicy,
  verifyAccountPassword,
  verifyPassword,
} from './password.ts';
import {
  ATOMIC_RATE_LIMIT_UPSERT_SQL,
  AUTH_RATE_LIMIT_POLICIES,
  buildLoginRateLimitKeys,
  buildRateLimitBucketKey,
  consumeRateLimitAtomic,
  evaluateRateLimitTransition,
  findCaseInsensitiveEmailDuplicates,
  normalizeEmail,
  resetRateLimitBucket,
  type SqlQueryExecutor,
} from './rate-limit.ts';
import {
  generateOpaqueToken,
  generateRecoveryCode,
  hashToken,
  isValidTokenHash,
  redactToken,
  verifyRecoveryCodeHash,
  verifyTokenHash,
} from './tokens.ts';

const TEST_SESSION_SECRET = 'unit-test-only-ephemeral-secret-at-least-32-chars!!';
const TEST_STRONG_PASSWORD = 'Coral-Harbor-Stethoscope-928!';

test('scrypt hashes use OWASP N=131072, r=8, p=1 with sufficient maxmem and unique salts', async () => {
  assert.equal(SCRYPT_N, 131_072);
  assert.equal(SCRYPT_R, 8);
  assert.equal(SCRYPT_P, 1);
  assert.equal(estimateScryptMemoryBytes(), 128 * 1024 * 1024);
  assert.ok(SCRYPT_MAXMEM_BYTES > estimateScryptMemoryBytes());

  const hashA = await hashPassword(TEST_STRONG_PASSWORD);
  const hashB = await hashPassword(TEST_STRONG_PASSWORD);

  assert.notEqual(hashA, hashB, 'Fresh random salts must produce distinct hashes');
  assert.match(hashA, /^scrypt\$v1\$131072\$8\$1\$[A-Za-z0-9_-]+\$[A-Za-z0-9_-]+$/);
  assert.equal(needsPasswordRehash(hashA), false);

  assert.equal(await verifyPassword(TEST_STRONG_PASSWORD, hashA), true);
  assert.equal(await verifyPassword('Wrong-Password-Value-999!', hashA), false);
  assert.equal(await verifyPassword('', hashA), false);

  // Account-level verification succeeds for active non-synthetic staff with valid hash
  assert.equal(
    await verifyAccountPassword(TEST_STRONG_PASSWORD, {
      passwordHash: hashA,
      isSynthetic: false,
      isActive: true,
    }),
    true,
  );

  // Synthetic and inactive accounts MUST NEVER authenticate even with a valid scrypt hash
  assert.equal(
    await verifyAccountPassword(TEST_STRONG_PASSWORD, {
      passwordHash: hashA,
      isSynthetic: true,
      isActive: true,
    }),
    false,
  );
  assert.equal(
    await verifyAccountPassword(TEST_STRONG_PASSWORD, {
      passwordHash: hashA,
      isSynthetic: false,
      isActive: false,
    }),
    false,
  );
});

test('password verification strictly rejects sentinel, null, malformed, and unsupported hashes', async () => {
  const invalidHashes: unknown[] = [
    null,
    undefined,
    '',
    '   ',
    SYNTHETIC_LOCKED_PASSWORD_SENTINEL,
    '!ANY_BANG_PREFIX_LOCKED_SENTINEL',
    '$2b$12$abcdefghijklmnopqrstuv12345678901234567890123456789012',
    '$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g',
    'scrypt$v2$131072$8$1$AAAA$BBBB',
    'scrypt$v1$1024$8$1$AAAAAAAAAAAAAAAAAAAAAA$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB', // weak N
    'scrypt$v1$100000$8$1$AAAAAAAAAAAAAAAAAAAAAA$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB', // non-power-of-2 N
    'scrypt$v1$131072$4$1$AAAAAAAAAAAAAAAAAAAAAA$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB', // unsupported r
    'scrypt$v1$131072$8$1$short$short',
    'not-even-a-hash',
  ];

  for (const badHash of invalidHashes) {
    assert.equal(parseStoredPasswordHash(badHash), null);
    assert.equal(await verifyPassword(TEST_STRONG_PASSWORD, badHash), false);
    assert.equal(needsPasswordRehash(badHash), true);
  }

  // Sentinel & null rejected at account level (with timing-equalization dummy check)
  assert.equal(
    await verifyAccountPassword(SYNTHETIC_LOCKED_PASSWORD_SENTINEL, {
      passwordHash: SYNTHETIC_LOCKED_PASSWORD_SENTINEL,
      isSynthetic: false,
      isActive: true,
    }),
    false,
  );
  assert.equal(
    await verifyAccountPassword(TEST_STRONG_PASSWORD, {
      passwordHash: null,
      isSynthetic: false,
      isActive: true,
    }),
    false,
  );
  assert.equal(await verifyAccountPassword(TEST_STRONG_PASSWORD, null), false);
});

test('password policy enforces length and rejects weak phrases', () => {
  assert.equal(validatePasswordPolicy(TEST_STRONG_PASSWORD).ok, true);
  assert.equal(validatePasswordPolicy('short').ok, false);
  assert.equal(validatePasswordPolicy('              ').ok, false);
  assert.equal(validatePasswordPolicy('CorrectPassword123!').ok, false);
  assert.equal(validatePasswordPolicy('a'.repeat(129)).ok, false);
});

test('opaque tokens and recovery codes generate unique CSPRNG values and store SHA-256 hashes only', () => {
  const t1 = generateOpaqueToken();
  const t2 = generateOpaqueToken();

  assert.notEqual(t1.rawToken, t2.rawToken);
  assert.notEqual(t1.tokenHash, t2.tokenHash);
  assert.equal(isValidTokenHash(t1.tokenHash), true);
  assert.equal(t1.tokenHash, hashToken(t1.rawToken));
  assert.notEqual(t1.tokenHash, t1.rawToken);

  assert.equal(verifyTokenHash(t1.rawToken, t1.tokenHash), true);
  assert.equal(verifyTokenHash(t2.rawToken, t1.tokenHash), false);
  assert.equal(verifyTokenHash(t1.rawToken, 'not-a-sha256-hex'), false);
  assert.equal(verifyTokenHash('', t1.tokenHash), false);
  assert.equal(redactToken(t1.rawToken), '[REDACTED_TOKEN]');

  const rc = generateRecoveryCode();
  assert.match(rc.displayCode, /^[A-Z2-9]{5}-[A-Z2-9]{5}-[A-Z2-9]{5}-[A-Z2-9]{5}$/);
  assert.equal(isValidTokenHash(rc.codeHash), true);
  assert.equal(verifyRecoveryCodeHash(rc.displayCode, rc.codeHash), true);
  assert.equal(verifyRecoveryCodeHash(rc.displayCode.toLowerCase().replaceAll('-', ' '), rc.codeHash), true);
  assert.equal(verifyRecoveryCodeHash('AAAAA-AAAAA-AAAAA-AAAAA', rc.codeHash), false);
});

test('cookies enforce __Host- prefix invariants, HttpOnly, Secure, SameSite=Lax, Path=/, and no Domain', () => {
  const token = generateOpaqueToken().rawToken;
  const header = serializeSessionCookie(token);

  assert.ok(header.startsWith(`${PROD_SESSION_COOKIE_NAME}=${token};`));
  assert.ok(header.includes('Path=/'));
  assert.ok(header.includes('HttpOnly'));
  assert.ok(header.includes('SameSite=Lax'));
  assert.ok(header.includes('Secure'));
  assert.equal(/Domain=/i.test(header), false);

  const cleared = serializeClearSessionCookie();
  assert.ok(cleared.startsWith(`${PROD_SESSION_COOKIE_NAME}=;`));
  assert.ok(cleared.includes('Max-Age=0'));
  assert.ok(cleared.includes('HttpOnly'));
  assert.ok(cleared.includes('SameSite=Lax'));
  assert.ok(cleared.includes('Secure'));
  assert.equal(/Domain=/i.test(cleared), false);

  const preAuth = serializePreAuthCsrfCookie(token);
  assert.ok(preAuth.startsWith(`${PREAUTH_CSRF_COOKIE_NAME}=${token};`));
  assert.ok(preAuth.includes('Secure'));

  // Weakening __Host- attributes must throw
  assert.throws(() => serializeSessionCookie(token, {secure: false}), /Secure=true/i);
  assert.throws(() => serializeSessionCookie(token, {path: '/portal'}), /Path=\//i);
  assert.throws(() => serializeSessionCookie(token, {domain: 'example.com'}), /Domain/i);
  assert.throws(() => serializeSessionCookie('bad;value\r\nInjected=1'), /disallowed|non-empty/i);

  // Safe cookie parsing ignores malformed entries and avoids prototype pollution
  const parsed = parseCookieHeader(
    `${PROD_SESSION_COOKIE_NAME}=${token}; __proto__=evil; bad name=1; ${PROD_SESSION_COOKIE_NAME}=duplicate`,
  );
  assert.equal(parsed.get(PROD_SESSION_COOKIE_NAME), token);
  assert.equal(parsed.has('bad name'), false);
  assert.equal(({} as Record<string, unknown>)['polluted'], undefined);
});

test('CSRF tokens are session-bound, pre-auth nonce-bound, and fail closed', () => {
  assert.equal(isStateChangingMethod('POST'), true);
  assert.equal(isStateChangingMethod('DELETE'), true);
  assert.equal(isStateChangingMethod('GET'), false);

  const tokenA = deriveSessionCsrfToken('session-aaa', TEST_SESSION_SECRET);
  const tokenB = deriveSessionCsrfToken('session-bbb', TEST_SESSION_SECRET);

  assert.notEqual(tokenA, tokenB);
  assert.equal(verifySessionCsrfToken(tokenA, 'session-aaa', TEST_SESSION_SECRET), true);
  assert.equal(verifySessionCsrfToken(tokenA, 'session-bbb', TEST_SESSION_SECRET), false);
  assert.equal(verifySessionCsrfToken(`${tokenA}x`, 'session-aaa', TEST_SESSION_SECRET), false);
  assert.equal(verifySessionCsrfToken('', 'session-aaa', TEST_SESSION_SECRET), false);

  const nonce = generateOpaqueToken().rawToken;
  const preAuth = derivePreAuthCsrfToken(nonce, TEST_SESSION_SECRET);
  assert.equal(verifyPreAuthCsrfToken(preAuth, nonce, TEST_SESSION_SECRET), true);
  assert.equal(verifyPreAuthCsrfToken(preAuth, generateOpaqueToken().rawToken, TEST_SESSION_SECRET), false);

  assert.throws(() => deriveSessionCsrfToken('session-aaa', 'too-short'), /SESSION_SECRET/);
});

test('Origin validation enforces explicit HTTPS APP_ORIGIN allowlist and rejects wildcards/null/cross-origin', () => {
  const allowlist = 'https://portal.jonexhospital.example, https://jonexhospital.example';
  const parsed = parseAllowedOrigins(allowlist);
  assert.equal(parsed.size, 2);

  assert.equal(
    validateRequestOrigin({
      appOriginEnv: allowlist,
      originHeader: 'https://portal.jonexhospital.example',
    }).ok,
    true,
  );
  // Referer fallback when Origin absent
  assert.equal(
    validateRequestOrigin({
      appOriginEnv: allowlist,
      refererHeader: 'https://jonexhospital.example/portal/login',
    }).ok,
    true,
  );
  // Cross-origin, null, missing, wildcard, unset allowlist, and HTTP when HTTPS required must fail
  assert.equal(
    validateRequestOrigin({appOriginEnv: allowlist, originHeader: 'https://evil.example'}).ok,
    false,
  );
  assert.equal(validateRequestOrigin({appOriginEnv: allowlist, originHeader: 'null'}).ok, false);
  assert.equal(validateRequestOrigin({appOriginEnv: allowlist}).ok, false);
  assert.equal(
    validateRequestOrigin({appOriginEnv: '', originHeader: 'https://portal.jonexhospital.example'}).ok,
    false,
  );
  assert.equal(
    validateRequestOrigin({appOriginEnv: '*', originHeader: 'https://portal.jonexhospital.example'}).ok,
    false,
  );
  assert.equal(
    validateRequestOrigin({
      appOriginEnv: 'http://portal.jonexhospital.example',
      originHeader: 'http://portal.jonexhospital.example',
      requireHttps: true,
    }).ok,
    false,
  );
});

test('rate limiting hashes identifiers, prevents easy permanent DoS lockout, and uses atomic UPSERT SQL', async () => {
  const keys = buildLoginRateLimitKeys('198.51.100.10', 'Staff.User@Example.org', TEST_SESSION_SECRET);
  assert.equal(isValidTokenHash(keys.ipKey), true);
  assert.equal(isValidTokenHash(keys.ipAccountKey), true);
  assert.equal(isValidTokenHash(keys.accountKey), true);
  assert.equal(keys.ipKey.includes('198.51.100.10'), false);
  assert.equal(keys.accountKey.includes('staff.user'), false);

  // Different casing maps to identical normalized key
  assert.equal(
    buildRateLimitBucketKey('login_account', 'STAFF.USER@EXAMPLE.ORG', TEST_SESSION_SECRET),
    keys.accountKey,
  );

  // Policy safeguards: global per-account threshold exceeds single-IP+account threshold and uses short cooldown
  assert.ok(AUTH_RATE_LIMIT_POLICIES.login_account.maxAttempts > AUTH_RATE_LIMIT_POLICIES.login_ip_account.maxAttempts);
  assert.ok(AUTH_RATE_LIMIT_POLICIES.login_account.blockDurationMs <= 5 * 60 * 1000);

  const policy = AUTH_RATE_LIMIT_POLICIES.login_ip_account;
  const start = new Date('2026-12-24T12:00:00.000Z');
  let state = null;
  for (let i = 1; i <= policy.maxAttempts; i++) {
    const decision = evaluateRateLimitTransition(state, policy, start);
    assert.equal(decision.allowed, true);
    assert.equal(decision.attemptCount, i);
    state = {
      attemptCount: decision.attemptCount,
      windowStartedAt: decision.windowStartedAt,
      blockedUntil: decision.blockedUntil,
    };
  }

  // Attempt #6 triggers temporary block
  const blocked = evaluateRateLimitTransition(state, policy, start);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.blockedUntil !== null);
  assert.ok(blocked.retryAfterSeconds > 0);

  // Still blocked mid-cooldown
  const stillBlocked = evaluateRateLimitTransition(
    {
      attemptCount: blocked.attemptCount,
      windowStartedAt: blocked.windowStartedAt,
      blockedUntil: blocked.blockedUntil,
    },
    policy,
    new Date(start.getTime() + 60_000),
  );
  assert.equal(stillBlocked.allowed, false);

  // Allowed again after cooldown expires (no permanent lockout)
  const recovered = evaluateRateLimitTransition(
    {
      attemptCount: blocked.attemptCount,
      windowStartedAt: blocked.windowStartedAt,
      blockedUntil: blocked.blockedUntil,
    },
    policy,
    new Date(start.getTime() + policy.blockDurationMs + 1_000),
  );
  assert.equal(recovered.allowed, true);
  assert.equal(recovered.attemptCount, 1);

  // Verify parameterized atomic SQL helper invocation
  const captured: Array<{text: string; values: readonly unknown[]}> = [];
  const mockExecutor: SqlQueryExecutor = {
    async query(text, values = []) {
      captured.push({text, values});
      return {
        rows: [
          {
            attempt_count: 1,
            window_started_at: start.toISOString(),
            blocked_until: null,
          },
        ],
      };
    },
  };
  const atomicResult = await consumeRateLimitAtomic(mockExecutor, keys.ipAccountKey, policy, start);
  assert.equal(atomicResult.allowed, true);
  assert.equal(captured[0]?.text, ATOMIC_RATE_LIMIT_UPSERT_SQL);
  assert.equal(captured[0]?.values[0], keys.ipAccountKey);

  await resetRateLimitBucket(mockExecutor, keys.ipAccountKey);
  assert.match(captured[1]?.text ?? '', /DELETE FROM "public"."auth_rate_limits"/);
});

test('case-insensitive email duplicate preflight identifies collisions without mutating inputs', () => {
  assert.equal(normalizeEmail('  Admin@Jonex.Org '), 'admin@jonex.org');

  const input = [
    'Alice@Hospital.org',
    'alice@hospital.org',
    'bob@hospital.org',
    'CHARLIE@hospital.org',
    '  charlie@Hospital.ORG  ',
    'charlie@hospital.org',
  ];
  const snapshot = [...input];
  const duplicates = findCaseInsensitiveEmailDuplicates(input);

  assert.deepEqual(input, snapshot, 'Preflight must never modify input records');
  assert.deepEqual(duplicates, [
    {normalizedEmail: 'alice@hospital.org', count: 2},
    {normalizedEmail: 'charlie@hospital.org', count: 3},
  ]);
  assert.deepEqual(findCaseInsensitiveEmailDuplicates(['a@x.org', 'b@x.org']), []);
});
