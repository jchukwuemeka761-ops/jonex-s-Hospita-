import {randomBytes, scrypt, timingSafeEqual} from 'node:crypto';

/**
 * OWASP-aligned scrypt configuration for Node.js 22 built-in crypto.
 * Memory required per derivation: 128 * N * r = 128 * 131072 * 8 = 134,217,728 bytes (128 MiB).
 * Node.js default maxmem is 32 MiB, so maxmem must be raised explicitly.
 */
export const SCRYPT_N = 131_072; // 2^17
export const SCRYPT_R = 8;
export const SCRYPT_P = 1;
export const SCRYPT_SALT_BYTES = 16;
export const SCRYPT_KEY_BYTES = 64;
export const SCRYPT_MAXMEM_BYTES = 256 * 1024 * 1024; // 256 MiB (2x core memory requirement)

export const SYNTHETIC_LOCKED_PASSWORD_SENTINEL = '!LOCKED_PHASE2_SETUP_REQUIRED';

export const PASSWORD_MIN_LENGTH = 14;
export const PASSWORD_MAX_LENGTH = 128;

const MIN_ACCEPTED_N = 16_384;
const MAX_ACCEPTED_N = 262_144;
const ALLOWED_R = 8;
const MIN_ACCEPTED_P = 1;
const MAX_ACCEPTED_P = 4;

const STORED_HASH_PATTERN =
  /^scrypt\$v1\$(\d+)\$(\d+)\$(\d+)\$([A-Za-z0-9_-]+)\$([A-Za-z0-9_-]+)$/;

const COMMON_WEAK_SUBSTRINGS: readonly string[] = [
  'password',
  'qwerty',
  '123456',
  'letmein',
  'welcome',
  'jonexhospital',
  'admin123',
  'hospital123',
];

export interface ParsedScryptHash {
  readonly n: number;
  readonly r: number;
  readonly p: number;
  readonly salt: Buffer;
  readonly key: Buffer;
}

export interface PasswordAccountState {
  readonly passwordHash: string | null | undefined;
  readonly isSynthetic: boolean;
  readonly isActive: boolean;
}

export interface PasswordPolicyResult {
  readonly ok: boolean;
  readonly errors: readonly string[];
}

function isPowerOfTwo(value: number): boolean {
  return Number.isInteger(value) && value > 0 && (value & (value - 1)) === 0;
}

export const DEFAULT_SCRYPT_MAX_CONCURRENT = 2; // 2 * 128 MiB = 256 MiB peak active RAM
export const DEFAULT_SCRYPT_MAX_QUEUE = 16;
export const DEFAULT_SCRYPT_WAIT_TIMEOUT_MS = 5_000;

export class ScryptConcurrencyError extends Error {
  readonly code = 'SCRYPT_CONCURRENCY_LIMIT';
  readonly status = 503;

  constructor(message = 'Authentication service is temporarily busy. Please retry shortly.') {
    super(message);
    this.name = 'ScryptConcurrencyError';
  }
}

export interface ConcurrencyLimiter {
  run<T>(task: () => Promise<T>): Promise<T>;
  stats(): {readonly active: number; readonly queued: number; readonly maxConcurrent: number; readonly maxQueue: number};
}

/**
 * Bounded FIFO concurrency limiter used to cap peak scrypt RAM usage across
 * concurrent login and password-hashing requests.
 */
export function createConcurrencyLimiter(options: {
  readonly maxConcurrent: number;
  readonly maxQueue: number;
  readonly waitTimeoutMs: number;
}): ConcurrencyLimiter {
  if (!Number.isInteger(options.maxConcurrent) || options.maxConcurrent < 1) {
    throw new Error('maxConcurrent must be a positive integer.');
  }
  if (!Number.isInteger(options.maxQueue) || options.maxQueue < 0) {
    throw new Error('maxQueue must be a non-negative integer.');
  }
  if (!Number.isInteger(options.waitTimeoutMs) || options.waitTimeoutMs < 1) {
    throw new Error('waitTimeoutMs must be a positive integer.');
  }

  let active = 0;
  const queue: Array<{
    readonly start: () => void;
    readonly timer: ReturnType<typeof setTimeout>;
  }> = [];

  const release = (): void => {
    active -= 1;
    const next = queue.shift();
    if (next) {
      clearTimeout(next.timer);
      active += 1;
      next.start();
    }
  };

  return {
    run<T>(task: () => Promise<T>): Promise<T> {
      return new Promise<T>((resolve, reject) => {
        const execute = (): void => {
          Promise.resolve()
            .then(task)
            .then(resolve, reject)
            .finally(release);
        };

        if (active < options.maxConcurrent) {
          active += 1;
          execute();
          return;
        }

        if (queue.length >= options.maxQueue) {
          reject(new ScryptConcurrencyError());
          return;
        }

        const entry: {
          readonly start: () => void;
          timer: ReturnType<typeof setTimeout>;
        } = {
          start: execute,
          timer: setTimeout(() => {
            const idx = queue.indexOf(entry);
            if (idx !== -1) {
              queue.splice(idx, 1);
            }
            reject(new ScryptConcurrencyError());
          }, options.waitTimeoutMs),
        };
        if (typeof entry.timer.unref === 'function') {
          entry.timer.unref();
        }
        queue.push(entry);
      });
    },
    stats() {
      return {
        active,
        queued: queue.length,
        maxConcurrent: options.maxConcurrent,
        maxQueue: options.maxQueue,
      };
    },
  };
}

const scryptLimiter = createConcurrencyLimiter({
  maxConcurrent: DEFAULT_SCRYPT_MAX_CONCURRENT,
  maxQueue: DEFAULT_SCRYPT_MAX_QUEUE,
  waitTimeoutMs: DEFAULT_SCRYPT_WAIT_TIMEOUT_MS,
});

export function getScryptLimiterStats(): ReturnType<ConcurrencyLimiter['stats']> {
  return scryptLimiter.stats();
}

function deriveScryptKey(
  password: string,
  salt: Buffer,
  n: number,
  r: number,
  p: number,
  keyLength: number,
): Promise<Buffer> {
  return scryptLimiter.run(
    () =>
      new Promise<Buffer>((resolve, reject) => {
        scrypt(
          password.normalize('NFKC'),
          salt,
          keyLength,
          {N: n, r, p, maxmem: SCRYPT_MAXMEM_BYTES},
          (err, derivedKey) => {
            if (err) {
              reject(err);
              return;
            }
            resolve(derivedKey);
          },
        );
      }),
  );
}

/**
 * Estimates the minimum RAM required by scrypt (128 * N * r bytes).
 */
export function estimateScryptMemoryBytes(
  n: number = SCRYPT_N,
  r: number = SCRYPT_R,
): number {
  return 128 * n * r;
}

export interface PasswordPolicyContext {
  readonly email?: string;
  readonly firstName?: string;
  readonly lastName?: string;
}

const MIN_PERSONAL_IDENTIFIER_LENGTH = 3;

function extractPersonalIdentifierTerms(context?: PasswordPolicyContext): readonly string[] {
  if (!context) {
    return [];
  }
  const terms = new Set<string>();
  const addTerm = (raw: string | undefined): void => {
    if (!raw) return;
    const normalized = raw.normalize('NFKC').trim().toLowerCase();
    if (normalized.length >= MIN_PERSONAL_IDENTIFIER_LENGTH) {
      terms.add(normalized);
    }
  };

  if (context.email) {
    const emailNorm = context.email.normalize('NFKC').trim().toLowerCase();
    const atIndex = emailNorm.indexOf('@');
    const localPart = atIndex > 0 ? emailNorm.slice(0, atIndex) : '';
    addTerm(localPart);
    // Also check individual dot/underscore/hyphen separated tokens of >= 3 chars in email local-part.
    for (const part of localPart.split(/[._+-]+/)) {
      addTerm(part);
    }
  }
  addTerm(context.firstName);
  addTerm(context.lastName);
  return [...terms];
}

/**
 * Validates that a password meets baseline staff account strength rules.
 * Applies NFKC normalization consistently with scrypt derivation and optionally
 * rejects passwords containing the user's email local-part, first name, or last name.
 */
export function validatePasswordPolicy(
  password: unknown,
  context?: PasswordPolicyContext,
): PasswordPolicyResult {
  const errors: string[] = [];
  if (typeof password !== 'string') {
    return {ok: false, errors: ['Password must be a string.']};
  }
  const normalized = password.normalize('NFKC');
  if (normalized.trim().length === 0) {
    return {ok: false, errors: ['Password cannot be blank or whitespace-only.']};
  }
  if (normalized.length < PASSWORD_MIN_LENGTH) {
    errors.push(`Password must be at least ${PASSWORD_MIN_LENGTH} characters long.`);
  }
  if (password.length > PASSWORD_MAX_LENGTH || normalized.length > PASSWORD_MAX_LENGTH) {
    errors.push(`Password must be no more than ${PASSWORD_MAX_LENGTH} characters long.`);
  }
  const lowered = normalized.toLowerCase();
  if (COMMON_WEAK_SUBSTRINGS.some((fragment) => lowered.includes(fragment))) {
    errors.push('Password contains a disallowed common or predictable phrase.');
  }
  const personalTerms = extractPersonalIdentifierTerms(context);
  if (personalTerms.some((term) => lowered.includes(term))) {
    errors.push('Password must not contain your name or email identifier.');
  }
  return {ok: errors.length === 0, errors};
}

/**
 * Parses and strictly validates a versioned stored scrypt hash.
 * Returns null for missing, sentinel, unsupported, or malformed values.
 */
export function parseStoredPasswordHash(storedHash: unknown): ParsedScryptHash | null {
  if (typeof storedHash !== 'string' || storedHash.length === 0) {
    return null;
  }
  if (storedHash.startsWith('!') || storedHash === SYNTHETIC_LOCKED_PASSWORD_SENTINEL) {
    return null;
  }

  const match = STORED_HASH_PATTERN.exec(storedHash);
  if (!match) {
    return null;
  }

  const n = Number(match[1]);
  const r = Number(match[2]);
  const p = Number(match[3]);
  const saltEncoded = match[4];
  const keyEncoded = match[5];

  if (
    !Number.isSafeInteger(n) ||
    !Number.isSafeInteger(r) ||
    !Number.isSafeInteger(p) ||
    !isPowerOfTwo(n) ||
    n < MIN_ACCEPTED_N ||
    n > MAX_ACCEPTED_N ||
    r !== ALLOWED_R ||
    p < MIN_ACCEPTED_P ||
    p > MAX_ACCEPTED_P
  ) {
    return null;
  }

  const salt = Buffer.from(saltEncoded, 'base64url');
  const key = Buffer.from(keyEncoded, 'base64url');

  // Verify exact expected lengths and canonical base64url encoding (no non-zero trailing bits).
  if (
    salt.length !== SCRYPT_SALT_BYTES ||
    key.length !== SCRYPT_KEY_BYTES ||
    salt.toString('base64url') !== saltEncoded ||
    key.toString('base64url') !== keyEncoded
  ) {
    return null;
  }

  return {n, r, p, salt, key};
}

/**
 * Hashes a plaintext password using OWASP-aligned scrypt (N=131072, r=8, p=1)
 * with a fresh cryptographically random salt.
 */
export async function hashPassword(password: string): Promise<string> {
  if (typeof password !== 'string' || password.length === 0 || password.length > PASSWORD_MAX_LENGTH) {
    throw new Error(`Password length must be between 1 and ${PASSWORD_MAX_LENGTH} characters.`);
  }
  const salt = randomBytes(SCRYPT_SALT_BYTES);
  const derivedKey = await deriveScryptKey(
    password,
    salt,
    SCRYPT_N,
    SCRYPT_R,
    SCRYPT_P,
    SCRYPT_KEY_BYTES,
  );
  return `scrypt$v1$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64url')}$${derivedKey.toString('base64url')}`;
}

/**
 * Constant-time verification of a plaintext password against a stored scrypt hash.
 * Always rejects null, sentinel, malformed, and unsupported hash formats.
 */
export async function verifyPassword(
  plainPassword: unknown,
  storedHash: unknown,
): Promise<boolean> {
  if (typeof plainPassword !== 'string' || plainPassword.length === 0 || plainPassword.length > PASSWORD_MAX_LENGTH) {
    return false;
  }

  const parsed = parseStoredPasswordHash(storedHash);
  if (!parsed) {
    return false;
  }

  const derived = await deriveScryptKey(
    plainPassword,
    parsed.salt,
    parsed.n,
    parsed.r,
    parsed.p,
    parsed.key.length,
  );

  if (derived.length !== parsed.key.length) {
    return false;
  }
  return timingSafeEqual(derived, parsed.key);
}

let cachedDummyHashPromise: Promise<string> | null = null;

function getDummyPasswordHash(): Promise<string> {
  if (!cachedDummyHashPromise) {
    const randomUnusableInput = randomBytes(32).toString('base64url');
    cachedDummyHashPromise = hashPassword(randomUnusableInput);
  }
  return cachedDummyHashPromise;
}

/**
 * Performs a dummy scrypt derivation against an ephemeral startup-generated hash
 * to equalize response timing for missing, locked, inactive, or synthetic accounts.
 */
export async function runDummyPasswordVerification(plainPassword: unknown): Promise<void> {
  const input =
    typeof plainPassword === 'string' && plainPassword.length > 0 && plainPassword.length <= PASSWORD_MAX_LENGTH
      ? plainPassword
      : 'timing-equalization-placeholder';
  const dummyHash = await getDummyPasswordHash();
  await verifyPassword(input, dummyHash);
}

/**
 * Full account-level password verification enforcing:
 * - Synthetic seed accounts can NEVER authenticate.
 * - Inactive accounts can NEVER authenticate.
 * - Null, locked-sentinel, or malformed hashes can NEVER authenticate.
 * - Dummy scrypt verification executes on rejected states to mitigate timing enumeration.
 */
export async function verifyAccountPassword(
  plainPassword: unknown,
  account: PasswordAccountState | null | undefined,
): Promise<boolean> {
  if (
    !account ||
    account.isSynthetic ||
    !account.isActive ||
    !parseStoredPasswordHash(account.passwordHash)
  ) {
    await runDummyPasswordVerification(plainPassword);
    return false;
  }
  return verifyPassword(plainPassword, account.passwordHash);
}

/**
 * Returns true if a valid stored hash uses parameters weaker than the current default
 * and should be transparently rehashed on the next successful login.
 */
export function needsPasswordRehash(storedHash: unknown): boolean {
  const parsed = parseStoredPasswordHash(storedHash);
  if (!parsed) {
    return true;
  }
  return parsed.n < SCRYPT_N || parsed.r < SCRYPT_R || parsed.p < SCRYPT_P;
}
