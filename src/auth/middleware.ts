import express, {type NextFunction, type Request, type Response, type Router} from 'express';
import {AUTH_AUDIT_ACTIONS} from './audit.ts';
import {createPostgresBootstrapRateLimiter, type BootstrapRateLimiter} from './bootstrap-rate-limit.ts';
import {createPostgresBootstrapRepository, SUPER_ADMIN_ROLE_SLUG, type BootstrapRepository} from './bootstrap-repository.ts';
import {
  assertStrictBootstrapDevelopmentEnvironment,
  BOOTSTRAP_DEV_ONLY_MESSAGE,
  executeAdminBootstrap,
  type BootstrapServiceDeps,
} from './bootstrap-service.ts';
import {loadAuthRuntimeConfig} from './config.ts';
import {
  parseCookieHeader,
  PREAUTH_CSRF_COOKIE_NAME,
  PROD_SESSION_COOKIE_NAME,
  serializeClearSessionCookie,
} from './cookies.ts';
import {
  CSRF_HEADER_NAME,
  validateRequestOrigin,
  verifyPreAuthCsrfToken,
  verifySessionCsrfToken,
} from './csrf.ts';
import {
  createNeonSqlExecutor,
  createPostgresAuthRepository,
  type AuthRepository,
} from './repository.ts';
import {
  authenticateStaffLogin,
  issuePreAuthCsrf,
  logoutSession,
  validateSessionToken,
  type AuthenticatedContext,
  type AuthServiceDeps,
} from './service.ts';

export interface AuthenticatedRequest extends Request {
  auth?: AuthenticatedContext;
}

export type AuthDepsProvider = () => AuthServiceDeps;
export type BootstrapDepsProvider = () => BootstrapServiceDeps;

let cachedRepo: AuthRepository | null = null;
let cachedRepoUrl = '';
let cachedBootstrapRepo: BootstrapRepository | null = null;
let cachedBootstrapRepoUrl = '';
let cachedBootstrapRateLimiter: BootstrapRateLimiter | null = null;
let cachedBootstrapRateLimiterUrl = '';

/**
 * Default fail-closed runtime provider backed by validated env secrets and Neon PostgreSQL.
 */
export function getDefaultAuthServiceDeps(): AuthServiceDeps {
  const config = loadAuthRuntimeConfig();
  if (!cachedRepo || cachedRepoUrl !== config.databaseUrl) {
    const executor = createNeonSqlExecutor(config.databaseUrl);
    cachedRepo = createPostgresAuthRepository(executor);
    cachedRepoUrl = config.databaseUrl;
  }
  return {
    repo: cachedRepo,
    config: {
      sessionSecret: config.sessionSecret,
      appOriginEnv: config.appOriginEnv,
    },
  };
}

/**
 * Default fail-closed provider for the one-time, development-only Super Administrator bootstrap route.
 * Uses the persistent PostgreSQL-backed rate limiter (never in-memory).
 * Refuses to initialize database clients outside verified development environments.
 * Never creates tokens or modifies the database on load.
 */
export function getDefaultBootstrapServiceDeps(): BootstrapServiceDeps {
  const config = loadAuthRuntimeConfig();
  const targetEnv = {
    databaseUrl: config.databaseUrl,
    appEnv: config.appEnv,
    nodeEnv: config.nodeEnv,
    expectedDevDbName: (process.env['EXPECTED_DEV_DB_NAME'] ?? '').trim(),
    expectedDevFingerprint: (process.env['EXPECTED_DEV_DB_FINGERPRINT'] ?? '').trim(),
  };

  const envCheck = assertStrictBootstrapDevelopmentEnvironment(targetEnv);
  if (!envCheck.ok) {
    throw new Error(BOOTSTRAP_DEV_ONLY_MESSAGE);
  }

  if (!cachedBootstrapRepo || cachedBootstrapRepoUrl !== config.databaseUrl) {
    cachedBootstrapRepo = createPostgresBootstrapRepository(config.databaseUrl);
    cachedBootstrapRepoUrl = config.databaseUrl;
  }
  if (!cachedBootstrapRateLimiter || cachedBootstrapRateLimiterUrl !== config.databaseUrl) {
    const executor = createNeonSqlExecutor(config.databaseUrl);
    cachedBootstrapRateLimiter = createPostgresBootstrapRateLimiter(executor);
    cachedBootstrapRateLimiterUrl = config.databaseUrl;
  }
  return {
    repo: cachedBootstrapRepo,
    rateLimiter: cachedBootstrapRateLimiter,
    sessionSecret: config.sessionSecret,
    appOriginEnv: config.appOriginEnv,
    targetEnv,
  };
}

/**
 * Returns true when an authenticated Super Administrator session has not yet
 * enrolled and verified MFA (Phase 3D). Such sessions remain restricted to
 * session inspection, logout, and (future) MFA enrollment endpoints only.
 */
export function isMfaRestrictedAdminSession(auth: AuthenticatedContext): boolean {
  const isSuperAdmin = auth.roles.some((r) => r.slug === SUPER_ADMIN_ROLE_SLUG);
  if (!isSuperAdmin) {
    return false;
  }
  return !auth.user.mfaEnabled || auth.session.authMethod === 'password';
}

function getClientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

function getHeaderString(req: Request, name: string): string | undefined {
  const value = req.headers[name.toLowerCase()];
  if (typeof value === 'string') {
    return value;
  }
  if (Array.isArray(value) && typeof value[0] === 'string') {
    return value[0];
  }
  return undefined;
}

function setCookies(res: Response, cookies: readonly string[]): void {
  if (cookies.length === 0) {
    return;
  }
  res.setHeader('Set-Cookie', [...cookies]);
}

function sendNoStoreError(res: Response, status: number, message: string): void {
  res.setHeader('Cache-Control', 'no-store');
  res.status(status).json({error: message});
}

function resolveDepsSafe(
  depsProvider: AuthDepsProvider,
  res: Response,
): AuthServiceDeps | null {
  try {
    return depsProvider();
  } catch {
    sendNoStoreError(res, 503, 'Authentication service is not configured.');
    return null;
  }
}

/**
 * Validates the HTTP Origin header strictly against the configured HTTPS APP_ORIGIN allowlist.
 * Fails closed when APP_ORIGIN is missing, invalid, contains wildcards, or does not match.
 */
export function requireValidOrigin(
  depsProvider: AuthDepsProvider = getDefaultAuthServiceDeps,
) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const deps = resolveDepsSafe(depsProvider, res);
    if (!deps) {
      return;
    }

    const originCheck = validateRequestOrigin({
      appOriginEnv: deps.config.appOriginEnv,
      originHeader: getHeaderString(req, 'origin'),
      requireHttps: true,
      allowRefererFallback: false,
    });

    if (!originCheck.ok) {
      sendNoStoreError(res, 403, 'Request origin is not permitted.');
      return;
    }
    next();
  };
}

/**
 * Verifies the pre-authentication CSRF token header against the HttpOnly nonce cookie.
 */
export function requirePreAuthCsrf(
  depsProvider: AuthDepsProvider = getDefaultAuthServiceDeps,
) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const deps = resolveDepsSafe(depsProvider, res);
    if (!deps) {
      return;
    }

    const cookies = parseCookieHeader(getHeaderString(req, 'cookie'));
    const cookieNonce = cookies.get(PREAUTH_CSRF_COOKIE_NAME);
    const providedToken = getHeaderString(req, CSRF_HEADER_NAME);

    if (!verifyPreAuthCsrfToken(providedToken, cookieNonce, deps.config.sessionSecret)) {
      sendNoStoreError(res, 403, 'Invalid or missing CSRF token.');
      return;
    }
    next();
  };
}

/**
 * Verifies the session-bound CSRF token header for authenticated state-changing requests.
 */
export function requireSessionCsrf(
  depsProvider: AuthDepsProvider = getDefaultAuthServiceDeps,
) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    const deps = resolveDepsSafe(depsProvider, res);
    if (!deps) {
      return;
    }

    if (!req.auth) {
      sendNoStoreError(res, 401, 'Authentication required.');
      return;
    }

    const providedToken = getHeaderString(req, CSRF_HEADER_NAME);
    if (!verifySessionCsrfToken(providedToken, req.auth.session.id, deps.config.sessionSecret)) {
      sendNoStoreError(res, 403, 'Invalid or missing CSRF token.');
      return;
    }
    next();
  };
}

/**
 * Authenticates the request using the server-side session stored in PostgreSQL
 * referenced by the hardened __Host-jnx_session cookie.
 * Enforces revocation, account eligibility, 30-minute idle timeout, and 12-hour absolute timeout.
 */
export function requireAuthenticatedUser(
  depsProvider: AuthDepsProvider = getDefaultAuthServiceDeps,
) {
  return async (
    req: AuthenticatedRequest,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    res.setHeader('Cache-Control', 'no-store');
    const deps = resolveDepsSafe(depsProvider, res);
    if (!deps) {
      return;
    }

    try {
      const cookies = parseCookieHeader(getHeaderString(req, 'cookie'));
      const rawToken = cookies.get(PROD_SESSION_COOKIE_NAME);
      const validation = await validateSessionToken(deps, rawToken, getClientIp(req));

      if (!validation.ok) {
        if (validation.reason !== 'missing_session') {
          setCookies(res, [serializeClearSessionCookie({name: PROD_SESSION_COOKIE_NAME})]);
        }
        sendNoStoreError(res, 401, 'Authentication required.');
        return;
      }

      req.auth = validation.context;
      next();
    } catch {
      sendNoStoreError(res, 500, 'Unable to verify authentication session.');
    }
  };
}

/**
 * Server-side RBAC authorization middleware.
 * Always verifies the permission directly against PostgreSQL via:
 * user_roles -> role_permissions -> roles -> permissions.
 * Denies access by default and records append-only audit logs on denial.
 */
export function requirePermission(
  permissionCode: string,
  depsProvider: AuthDepsProvider = getDefaultAuthServiceDeps,
) {
  const normalizedPermission = permissionCode.trim();
  if (!normalizedPermission) {
    throw new Error('requirePermission requires a non-empty permission code.');
  }

  return async (
    req: AuthenticatedRequest,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    res.setHeader('Cache-Control', 'no-store');
    const deps = resolveDepsSafe(depsProvider, res);
    if (!deps) {
      return;
    }

    if (!req.auth) {
      sendNoStoreError(res, 401, 'Authentication required.');
      return;
    }

    try {
      // Enforce pre-MFA restriction: newly bootstrapped Super Administrators cannot
      // access permission-gated clinical or administrative routes until Phase 3D MFA is verified.
      if (isMfaRestrictedAdminSession(req.auth)) {
        await deps.repo.appendAuditLog({
          actorUserId: req.auth.user.id,
          action: AUTH_AUDIT_ACTIONS.AUTHORIZATION_DENIED,
          entityType: 'permission',
          entityId: normalizedPermission,
          metadata: {
            reason: 'mfa_required',
            method: req.method,
            path: req.path,
            sessionId: req.auth.session.id,
          },
          ipAddress: getClientIp(req),
        });
        res.setHeader('Cache-Control', 'no-store');
        res.status(403).json({
          error:
            'Multi-factor authentication enrollment and verification are required before accessing this resource.',
          code: 'MFA_REQUIRED',
        });
        return;
      }

      const allowed = await deps.repo.userHasPermission(req.auth.user.id, normalizedPermission);
      if (!allowed) {
        await deps.repo.appendAuditLog({
          actorUserId: req.auth.user.id,
          action: AUTH_AUDIT_ACTIONS.AUTHORIZATION_DENIED,
          entityType: 'permission',
          entityId: normalizedPermission,
          metadata: {
            method: req.method,
            path: req.path,
            sessionId: req.auth.session.id,
          },
          ipAddress: getClientIp(req),
        });
        sendNoStoreError(res, 403, 'Access denied.');
        return;
      }
      next();
    } catch {
      sendNoStoreError(res, 500, 'Unable to verify authorization permissions.');
    }
  };
}

/**
 * Creates the authentication router mounted at /api/auth.
 * Includes Phase 3B endpoints (csrf, login, logout, session) and the Phase 3C-2
 * one-time, self-closing POST /api/auth/bootstrap-admin endpoint.
 */
export function createAuthRouter(
  depsProvider: AuthDepsProvider = getDefaultAuthServiceDeps,
  bootstrapDepsProvider: BootstrapDepsProvider = getDefaultBootstrapServiceDeps,
): Router {
  const router = express.Router();

  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // Pre-auth CSRF token bootstrap for login (sets hardened HttpOnly nonce cookie).
  router.get('/csrf', (_req, res) => {
    const deps = resolveDepsSafe(depsProvider, res);
    if (!deps) {
      return;
    }
    const {cookieHeader, csrfToken} = issuePreAuthCsrf(deps.config.sessionSecret);
    setCookies(res, [cookieHeader]);
    res.status(200).json({csrfToken});
  });

  // POST /api/auth/login
  router.post(
    '/login',
    requireValidOrigin(depsProvider),
    requirePreAuthCsrf(depsProvider),
    async (req: Request, res: Response) => {
      const deps = resolveDepsSafe(depsProvider, res);
      if (!deps) {
        return;
      }

      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const cookies = parseCookieHeader(getHeaderString(req, 'cookie'));
      const existingSessionToken = cookies.get(PROD_SESSION_COOKIE_NAME) ?? null;

      try {
        const result = await authenticateStaffLogin(deps, {
          email: body['email'],
          password: body['password'],
          ipAddress: getClientIp(req),
          userAgent: getHeaderString(req, 'user-agent') ?? null,
          existingSessionToken,
        });

        if (!result.ok) {
          if (result.retryAfterSeconds) {
            res.setHeader('Retry-After', String(result.retryAfterSeconds));
          }
          if (result.cookies) {
            setCookies(res, result.cookies);
          }
          res.status(result.status).json(result.body);
          return;
        }

        setCookies(res, result.cookies);
        res.status(result.status).json(result.body);
      } catch {
        sendNoStoreError(res, 500, 'Authentication request could not be completed.');
      }
    },
  );

  // POST /api/auth/logout
  router.post(
    '/logout',
    requireValidOrigin(depsProvider),
    async (req: Request, res: Response) => {
      const deps = resolveDepsSafe(depsProvider, res);
      if (!deps) {
        return;
      }

      const cookies = parseCookieHeader(getHeaderString(req, 'cookie'));
      const rawSessionToken = cookies.get(PROD_SESSION_COOKIE_NAME);
      const preAuthNonce = cookies.get(PREAUTH_CSRF_COOKIE_NAME);
      const providedCsrf = getHeaderString(req, CSRF_HEADER_NAME);

      try {
        // Validate active session first so CSRF binds to that session if present.
        const validation = await validateSessionToken(deps, rawSessionToken, getClientIp(req));
        if (validation.ok) {
          if (
            !verifySessionCsrfToken(
              providedCsrf,
              validation.context.session.id,
              deps.config.sessionSecret,
            )
          ) {
            sendNoStoreError(res, 403, 'Invalid or missing CSRF token.');
            return;
          }
        } else if (!verifyPreAuthCsrfToken(providedCsrf, preAuthNonce, deps.config.sessionSecret)) {
          sendNoStoreError(res, 403, 'Invalid or missing CSRF token.');
          return;
        }

        const result = await logoutSession(deps, rawSessionToken, getClientIp(req));
        setCookies(res, result.cookies);
        res.status(200).json({loggedOut: true});
      } catch {
        sendNoStoreError(res, 500, 'Logout request could not be completed.');
      }
    },
  );

  // GET /api/auth/session
  router.get('/session', async (req: Request, res: Response) => {
    const deps = resolveDepsSafe(depsProvider, res);
    if (!deps) {
      return;
    }

    try {
      const cookies = parseCookieHeader(getHeaderString(req, 'cookie'));
      const rawSessionToken = cookies.get(PROD_SESSION_COOKIE_NAME);
      const validation = await validateSessionToken(deps, rawSessionToken, getClientIp(req));

      if (!validation.ok) {
        if (validation.reason !== 'missing_session') {
          setCookies(res, [serializeClearSessionCookie({name: PROD_SESSION_COOKIE_NAME})]);
        }
        res.status(401).json({authenticated: false, error: 'Authentication required.'});
        return;
      }

      const mfaRestricted = isMfaRestrictedAdminSession(validation.context);
      res.status(200).json({
        authenticated: true,
        user: validation.context.user,
        roles: validation.context.roles,
        permissions: mfaRestricted ? [] : validation.context.permissions,
        mfaEnrollmentRequired: mfaRestricted,
        session: validation.context.session,
        csrfToken: validation.context.csrfToken,
      });
    } catch {
      sendNoStoreError(res, 500, 'Unable to verify authentication session.');
    }
  });

  // POST /api/auth/bootstrap-admin (one-time, permanently self-closing initial Super Admin setup)
  router.post(
    '/bootstrap-admin',
    requireValidOrigin(depsProvider),
    requirePreAuthCsrf(depsProvider),
    async (req: Request, res: Response) => {
      let bootstrapDeps: BootstrapServiceDeps;
      try {
        bootstrapDeps = bootstrapDepsProvider();
      } catch (err) {
        const message =
          err instanceof Error && err.message === BOOTSTRAP_DEV_ONLY_MESSAGE
            ? BOOTSTRAP_DEV_ONLY_MESSAGE
            : 'Authentication service is not configured.';
        sendNoStoreError(
          res,
          message === BOOTSTRAP_DEV_ONLY_MESSAGE ? 403 : 503,
          message,
        );
        return;
      }

      const body =
        req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};

      try {
        const result = await executeAdminBootstrap(bootstrapDeps, {
          bootstrapToken: body['bootstrapToken'],
          email: body['email'],
          password: body['password'],
          firstName: body['firstName'],
          lastName: body['lastName'],
          jobTitle: body['jobTitle'],
          ipAddress: getClientIp(req),
        });

        if (!result.ok) {
          if (result.retryAfterSeconds) {
            res.setHeader('Retry-After', String(result.retryAfterSeconds));
          }
          res.status(result.status).json(result.body);
          return;
        }

        res.status(result.status).json(result.body);
      } catch {
        sendNoStoreError(res, 500, 'Bootstrap request could not be completed.');
      }
    },
  );

  return router;
}
