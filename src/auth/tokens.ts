import {createHash, randomBytes, timingSafeEqual} from 'node:crypto';

export const SESSION_TOKEN_BYTES = 32; // 256 bits of CSPRNG entropy
export const ONE_TIME_TOKEN_BYTES = 32; // 256 bits of CSPRNG entropy

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // Excludes 0/O/1/I ambiguity
const RECOVERY_CODE_GROUPS = 4;
const RECOVERY_GROUP_LENGTH = 5;

export interface GeneratedTokenPair {
  /** Secret opaque token to send once to the client. Never store or log this value. */
  readonly rawToken: string;
  /** Lowercase 64-char SHA-256 hex digest safe for database lookup storage. */
  readonly tokenHash: string;
}

export function isValidTokenHash(value: unknown): value is string {
  return typeof value === 'string' && SHA256_HEX_PATTERN.test(value);
}

/**
 * Computes the lowercase SHA-256 hex digest of an opaque token.
 * Raw tokens must never be persisted in PostgreSQL or written to audit logs.
 */
export function hashToken(rawToken: string): string {
  if (typeof rawToken !== 'string' || rawToken.trim().length === 0) {
    throw new Error('Cannot hash an empty token.');
  }
  return createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

/**
 * Generates a cryptographically secure random opaque token along with its SHA-256 hash.
 */
export function generateOpaqueToken(byteLength: number = SESSION_TOKEN_BYTES): GeneratedTokenPair {
  if (!Number.isInteger(byteLength) || byteLength < 16 || byteLength > 128) {
    throw new Error('Token byteLength must be an integer between 16 and 128.');
  }
  const rawToken = randomBytes(byteLength).toString('base64url');
  return {
    rawToken,
    tokenHash: hashToken(rawToken),
  };
}

/**
 * Checks whether a candidate raw token matches the expected SHA-256 hex hash
 * using constant-time comparison.
 */
export function verifyTokenHash(rawToken: unknown, storedHashHex: unknown): boolean {
  if (
    typeof rawToken !== 'string' ||
    rawToken.length < 16 ||
    !BASE64URL_PATTERN.test(rawToken) ||
    !isValidTokenHash(storedHashHex)
  ) {
    return false;
  }
  const computed = Buffer.from(hashToken(rawToken), 'hex');
  const expected = Buffer.from(storedHashHex, 'hex');
  if (computed.length !== expected.length) {
    return false;
  }
  return timingSafeEqual(computed, expected);
}

/**
 * Normalizes a user-entered MFA recovery code (removes hyphens/spaces, uppercases).
 */
export function normalizeRecoveryCode(rawCode: string): string {
  return rawCode.replace(/[\s-]+/g, '').toUpperCase();
}

/**
 * Hashes a normalized single-use MFA recovery code with SHA-256 for storage.
 */
export function hashRecoveryCode(rawCode: string): string {
  const normalized = normalizeRecoveryCode(rawCode);
  if (normalized.length !== RECOVERY_CODE_GROUPS * RECOVERY_GROUP_LENGTH) {
    throw new Error('Invalid recovery code length.');
  }
  return createHash('sha256').update(`recovery-v1:${normalized}`, 'utf8').digest('hex');
}

/**
 * Generates a human-friendly single-use MFA recovery code (~100 bits entropy)
 * along with its SHA-256 hash.
 */
export function generateRecoveryCode(): {readonly displayCode: string; readonly codeHash: string} {
  const totalChars = RECOVERY_CODE_GROUPS * RECOVERY_GROUP_LENGTH;
  const random = randomBytes(totalChars);
  const chars: string[] = [];
  for (let i = 0; i < totalChars; i++) {
    chars.push(RECOVERY_ALPHABET[random[i] % RECOVERY_ALPHABET.length]);
  }
  const groups: string[] = [];
  for (let g = 0; g < RECOVERY_CODE_GROUPS; g++) {
    const start = g * RECOVERY_GROUP_LENGTH;
    groups.push(chars.slice(start, start + RECOVERY_GROUP_LENGTH).join(''));
  }
  const displayCode = groups.join('-');
  return {
    displayCode,
    codeHash: hashRecoveryCode(displayCode),
  };
}

/**
 * Timing-safe verification for a user-supplied MFA recovery code against a stored hash.
 */
export function verifyRecoveryCodeHash(rawCode: unknown, storedHashHex: unknown): boolean {
  if (typeof rawCode !== 'string' || !isValidTokenHash(storedHashHex)) {
    return false;
  }
  let computedHex: string;
  try {
    computedHex = hashRecoveryCode(rawCode);
  } catch {
    return false;
  }
  const computed = Buffer.from(computedHex, 'hex');
  const expected = Buffer.from(storedHashHex, 'hex');
  if (computed.length !== expected.length) {
    return false;
  }
  return timingSafeEqual(computed, expected);
}

/**
 * Redacts token-like strings from error/diagnostic output.
 */
export function redactToken(value: string): string {
  if (!value) {
    return '';
  }
  return '[REDACTED_TOKEN]';
}
