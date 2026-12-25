import {createHmac, timingSafeEqual} from 'node:crypto';

export const CSRF_HEADER_NAME = 'x-csrf-token';
export const MIN_SESSION_SECRET_LENGTH = 32;

const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export interface OriginValidationOptions {
  /** Comma-separated allowlist from process.env.APP_ORIGIN (e.g., "https://hospital.example.com"). */
  readonly appOriginEnv?: string;
  readonly originHeader?: string;
  readonly refererHeader?: string;
  readonly requireHttps?: boolean;
  readonly allowRefererFallback?: boolean;
}

export type OriginValidationResult =
  | {readonly ok: true; readonly matchedOrigin: string}
  | {readonly ok: false; readonly reason: string};

function assertValidSessionSecret(sessionSecret: string | undefined): string {
  const trimmed = (sessionSecret ?? '').trim();
  if (trimmed.length < MIN_SESSION_SECRET_LENGTH) {
    throw new Error(
      `SESSION_SECRET must be configured with at least ${MIN_SESSION_SECRET_LENGTH} characters.`,
    );
  }
  return trimmed;
}

function hmacBase64Url(secret: string, domain: string, bindingValue: string): string {
  return createHmac('sha256', secret)
    .update(`${domain}:${bindingValue}`, 'utf8')
    .digest('base64url');
}

function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/**
 * Returns true if the HTTP method mutates state and requires Origin + CSRF verification.
 */
export function isStateChangingMethod(method: string): boolean {
  return STATE_CHANGING_METHODS.has(method.trim().toUpperCase());
}

/**
 * Derives a deterministic, session-bound CSRF token using HMAC-SHA256.
 * Because the token is cryptographically bound to the server-side session ID,
 * a token minted for one session cannot be replayed against another session.
 */
export function deriveSessionCsrfToken(sessionId: string, sessionSecret: string): string {
  const secret = assertValidSessionSecret(sessionSecret);
  if (typeof sessionId !== 'string' || sessionId.trim().length === 0) {
    throw new Error('sessionId is required to derive a session-bound CSRF token.');
  }
  return hmacBase64Url(secret, 'jnx-csrf-session-v1', sessionId.trim());
}

/**
 * Timing-safe verification of a submitted X-CSRF-Token against the active session.
 */
export function verifySessionCsrfToken(
  providedToken: unknown,
  sessionId: string,
  sessionSecret: string,
): boolean {
  if (typeof providedToken !== 'string' || providedToken.trim().length === 0) {
    return false;
  }
  if (typeof sessionId !== 'string' || sessionId.trim().length === 0) {
    return false;
  }
  const expected = deriveSessionCsrfToken(sessionId, sessionSecret);
  return constantTimeEquals(providedToken.trim(), expected);
}

/**
 * Derives a pre-authentication CSRF token bound to an HttpOnly random nonce cookie
 * (used on login/reset endpoints before an authenticated session exists).
 */
export function derivePreAuthCsrfToken(nonce: string, sessionSecret: string): string {
  const secret = assertValidSessionSecret(sessionSecret);
  if (typeof nonce !== 'string' || nonce.trim().length < 16) {
    throw new Error('Pre-auth CSRF nonce must be at least 16 characters.');
  }
  return hmacBase64Url(secret, 'jnx-csrf-preauth-v1', nonce.trim());
}

/**
 * Timing-safe verification of a pre-auth CSRF token against its HttpOnly nonce cookie.
 */
export function verifyPreAuthCsrfToken(
  providedToken: unknown,
  cookieNonce: unknown,
  sessionSecret: string,
): boolean {
  if (
    typeof providedToken !== 'string' ||
    providedToken.trim().length === 0 ||
    typeof cookieNonce !== 'string' ||
    cookieNonce.trim().length < 16
  ) {
    return false;
  }
  const expected = derivePreAuthCsrfToken(cookieNonce, sessionSecret);
  return constantTimeEquals(providedToken.trim(), expected);
}

/**
 * Parses and validates an explicit APP_ORIGIN comma-separated allowlist.
 * Fail-closed: rejects empty lists, wildcards (*), non-HTTP(S) schemes, and HTTP when requireHttps=true.
 */
export function parseAllowedOrigins(
  appOriginEnv: string | undefined,
  options: {readonly requireHttps?: boolean} = {},
): ReadonlySet<string> {
  const requireHttps = options.requireHttps ?? true;
  const raw = (appOriginEnv ?? '').trim();
  const allowed = new Set<string>();
  if (!raw) {
    return allowed;
  }

  for (const part of raw.split(',')) {
    const entry = part.trim();
    if (!entry) {
      continue;
    }
    if (entry === '*' || entry.includes('*')) {
      throw new Error('APP_ORIGIN must not contain wildcards (*).');
    }
    let parsed: URL;
    try {
      parsed = new URL(entry);
    } catch {
      throw new Error(`APP_ORIGIN contains an invalid origin URL: "${entry}".`);
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new Error(`APP_ORIGIN must use https:// or http:// (got "${parsed.protocol}").`);
    }
    if (requireHttps && parsed.protocol !== 'https:') {
      throw new Error(`APP_ORIGIN must use https:// when HTTPS is required (got "${parsed.origin}").`);
    }
    if (parsed.origin === 'null') {
      throw new Error('APP_ORIGIN must not allow the opaque "null" origin.');
    }
    allowed.add(parsed.origin);
  }
  return allowed;
}

/**
 * Validates Origin (with optional Referer fallback) strictly against the explicit APP_ORIGIN allowlist.
 * Always rejects missing headers, "null" origins, wildcard allowlists, and cross-origin requests.
 */
export function validateRequestOrigin(options: OriginValidationOptions): OriginValidationResult {
  const requireHttps = options.requireHttps ?? true;
  const allowRefererFallback = options.allowRefererFallback ?? true;

  let allowedOrigins: ReadonlySet<string>;
  try {
    allowedOrigins = parseAllowedOrigins(options.appOriginEnv, {requireHttps});
  } catch (err) {
    return {
      ok: false,
      reason: err instanceof Error ? err.message : 'Invalid APP_ORIGIN configuration.',
    };
  }

  if (allowedOrigins.size === 0) {
    return {
      ok: false,
      reason: 'APP_ORIGIN allowlist is not configured; refusing state-changing request.',
    };
  }

  const originHeader = options.originHeader?.trim();
  if (originHeader !== undefined && originHeader.length > 0) {
    if (originHeader === 'null') {
      return {ok: false, reason: 'Opaque "null" Origin header is rejected.'};
    }
    let parsedOrigin: string;
    try {
      parsedOrigin = new URL(originHeader).origin;
    } catch {
      return {ok: false, reason: 'Malformed Origin header.'};
    }
    if (!allowedOrigins.has(parsedOrigin)) {
      return {ok: false, reason: 'Origin is not in the configured APP_ORIGIN allowlist.'};
    }
    return {ok: true, matchedOrigin: parsedOrigin};
  }

  if (allowRefererFallback) {
    const refererHeader = options.refererHeader?.trim();
    if (refererHeader !== undefined && refererHeader.length > 0) {
      let parsedRefererOrigin: string;
      try {
        parsedRefererOrigin = new URL(refererHeader).origin;
      } catch {
        return {ok: false, reason: 'Malformed Referer header.'};
      }
      if (parsedRefererOrigin === 'null' || !allowedOrigins.has(parsedRefererOrigin)) {
        return {ok: false, reason: 'Referer origin is not in the configured APP_ORIGIN allowlist.'};
      }
      return {ok: true, matchedOrigin: parsedRefererOrigin};
    }
  }

  return {ok: false, reason: 'Missing Origin and Referer headers on state-changing request.'};
}
