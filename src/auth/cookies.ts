/**
 * Production cookie security defaults for single-domain hospital portal deployment.
 * Uses the __Host- prefix invariant: Secure=true, Path=/, and NO Domain attribute.
 * Never weaken production cookie attributes to accommodate embedded preview iframes.
 */
export const PROD_SESSION_COOKIE_NAME = '__Host-jnx_session';
export const PREAUTH_CSRF_COOKIE_NAME = '__Host-jnx_csrf_nonce';

export const SESSION_IDLE_TIMEOUT_MS = 30 * 60 * 1000; // 30 minutes
export const SESSION_ABSOLUTE_TIMEOUT_MS = 12 * 60 * 60 * 1000; // 12 hours
export const PREAUTH_CSRF_MAX_AGE_SECONDS = 15 * 60; // 15 minutes

const COOKIE_NAME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const COOKIE_VALUE_PATTERN = /^[!#$%&'()*+\-./0-9:<=>?@A-Za-z[\]^_`{|}~]*$/;

export interface SecureCookieOptions {
  readonly name?: string;
  readonly maxAgeSeconds?: number;
  readonly path?: string;
  readonly secure?: boolean;
  readonly sameSite?: 'Lax' | 'Strict';
  readonly domain?: string;
}

function assertValidCookieAttributes(
  name: string,
  value: string,
  path: string,
  secure: boolean,
  sameSite: 'Lax' | 'Strict',
  domain: string | undefined,
): void {
  if (!COOKIE_NAME_PATTERN.test(name)) {
    throw new Error(`Invalid cookie name "${name}".`);
  }
  if (!COOKIE_VALUE_PATTERN.test(value)) {
    throw new Error('Cookie value contains disallowed characters.');
  }
  if (sameSite !== 'Lax' && sameSite !== 'Strict') {
    throw new Error('Unsupported SameSite policy. Only Lax or Strict are allowed.');
  }
  if (name.startsWith('__Host-')) {
    if (!secure) {
      throw new Error(`Cookie "${name}" uses __Host- prefix and MUST set Secure=true.`);
    }
    if (path !== '/') {
      throw new Error(`Cookie "${name}" uses __Host- prefix and MUST set Path=/.`);
    }
    if (domain) {
      throw new Error(`Cookie "${name}" uses __Host- prefix and MUST NOT set a Domain attribute.`);
    }
  }
  if (domain !== undefined && domain.trim().length > 0) {
    throw new Error('Session cookies must not set a Domain attribute.');
  }
}

/**
 * Serializes a hardened HttpOnly session cookie.
 * Always emits HttpOnly, Secure, SameSite=Lax, Path=/, and omits Domain.
 */
export function serializeSessionCookie(
  rawToken: string,
  options: SecureCookieOptions = {},
): string {
  if (typeof rawToken !== 'string' || rawToken.length < 16) {
    throw new Error('Session token must be a non-empty opaque token.');
  }

  const name = options.name ?? PROD_SESSION_COOKIE_NAME;
  const path = options.path ?? '/';
  const secure = options.secure ?? true;
  const sameSite = options.sameSite ?? 'Lax';
  const maxAgeSeconds = options.maxAgeSeconds ?? Math.floor(SESSION_ABSOLUTE_TIMEOUT_MS / 1000);

  if (!Number.isInteger(maxAgeSeconds) || maxAgeSeconds <= 0) {
    throw new Error('Cookie maxAgeSeconds must be a positive integer.');
  }

  assertValidCookieAttributes(name, rawToken, path, secure, sameSite, options.domain);

  const parts = [
    `${name}=${rawToken}`,
    `Path=${path}`,
    `Max-Age=${maxAgeSeconds}`,
    'HttpOnly',
    `SameSite=${sameSite}`,
  ];
  if (secure) {
    parts.push('Secure');
  }
  return parts.join('; ');
}

/**
 * Serializes a cookie-clearing header matching the exact security attributes of the session cookie.
 */
export function serializeClearSessionCookie(options: SecureCookieOptions = {}): string {
  const name = options.name ?? PROD_SESSION_COOKIE_NAME;
  const path = options.path ?? '/';
  const secure = options.secure ?? true;
  const sameSite = options.sameSite ?? 'Lax';

  assertValidCookieAttributes(name, '', path, secure, sameSite, options.domain);

  const parts = [
    `${name}=`,
    `Path=${path}`,
    'Max-Age=0',
    'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
    'HttpOnly',
    `SameSite=${sameSite}`,
  ];
  if (secure) {
    parts.push('Secure');
  }
  return parts.join('; ');
}

/**
 * Serializes a hardened HttpOnly pre-auth CSRF nonce cookie (paired with X-CSRF-Token header).
 */
export function serializePreAuthCsrfCookie(
  nonce: string,
  options: Omit<SecureCookieOptions, 'name'> = {},
): string {
  return serializeSessionCookie(nonce, {
    ...options,
    name: PREAUTH_CSRF_COOKIE_NAME,
    maxAgeSeconds: options.maxAgeSeconds ?? PREAUTH_CSRF_MAX_AGE_SECONDS,
  });
}

/**
 * Safely parses an HTTP Cookie header into a Map (immune to prototype pollution).
 */
export function parseCookieHeader(cookieHeader: string | undefined): Map<string, string> {
  const result = new Map<string, string>();
  if (!cookieHeader || typeof cookieHeader !== 'string') {
    return result;
  }

  const pairs = cookieHeader.split(';');
  for (const pair of pairs) {
    const eqIndex = pair.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }
    const name = pair.slice(0, eqIndex).trim();
    const rawValue = pair.slice(eqIndex + 1).trim();
    if (!COOKIE_NAME_PATTERN.test(name)) {
      continue;
    }
    // RFC 6265: first occurrence wins if duplicate cookie names are sent.
    if (!result.has(name)) {
      result.set(name, rawValue);
    }
  }
  return result;
}
