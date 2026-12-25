import {MIN_SESSION_SECRET_LENGTH, parseAllowedOrigins} from './csrf.ts';

export interface AuthRuntimeConfig {
  readonly sessionSecret: string;
  readonly appOriginEnv: string;
  readonly allowedOrigins: ReadonlySet<string>;
  readonly databaseUrl: string;
  readonly appEnv: string;
  readonly nodeEnv: string;
}

export interface AuthConfigStatus {
  readonly ok: boolean;
  readonly sessionSecretConfigured: boolean;
  readonly sessionSecretValid: boolean;
  readonly appOriginConfigured: boolean;
  readonly appOriginValid: boolean;
  readonly databaseUrlConfigured: boolean;
  readonly issues: readonly string[];
}

/**
 * Reports authentication configuration readiness without exposing secret values.
 */
export function inspectAuthRuntimeConfig(
  env: Readonly<Record<string, string | undefined>> = process.env,
): AuthConfigStatus {
  const issues: string[] = [];
  const sessionSecret = (env['SESSION_SECRET'] ?? '').trim();
  const appOriginEnv = (env['APP_ORIGIN'] ?? '').trim();
  const databaseUrl = (env['DATABASE_URL'] ?? '').trim();

  const sessionSecretConfigured = sessionSecret.length > 0;
  const sessionSecretValid = sessionSecret.length >= MIN_SESSION_SECRET_LENGTH;
  if (!sessionSecretConfigured) {
    issues.push('SESSION_SECRET is missing.');
  } else if (!sessionSecretValid) {
    issues.push(`SESSION_SECRET must be at least ${MIN_SESSION_SECRET_LENGTH} characters.`);
  }

  const appOriginConfigured = appOriginEnv.length > 0;
  let appOriginValid = false;
  if (!appOriginConfigured) {
    issues.push('APP_ORIGIN is missing.');
  } else {
    try {
      const parsed = parseAllowedOrigins(appOriginEnv, {requireHttps: true});
      appOriginValid = parsed.size > 0;
      if (!appOriginValid) {
        issues.push('APP_ORIGIN must specify at least one HTTPS origin.');
      }
    } catch (err) {
      issues.push(err instanceof Error ? err.message : 'APP_ORIGIN is invalid.');
    }
  }

  const databaseUrlConfigured = databaseUrl.length > 0;
  if (!databaseUrlConfigured) {
    issues.push('DATABASE_URL is missing.');
  }

  return {
    ok: sessionSecretValid && appOriginValid && databaseUrlConfigured,
    sessionSecretConfigured,
    sessionSecretValid,
    appOriginConfigured,
    appOriginValid,
    databaseUrlConfigured,
    issues,
  };
}

/**
 * Loads validated authentication configuration and fails closed when any required
 * secret or origin allowlist value is missing or invalid.
 */
export function loadAuthRuntimeConfig(
  env: Readonly<Record<string, string | undefined>> = process.env,
): AuthRuntimeConfig {
  const status = inspectAuthRuntimeConfig(env);
  if (!status.ok) {
    throw new Error(`Authentication configuration is incomplete: ${status.issues.join(' ')}`);
  }

  const appOriginEnv = (env['APP_ORIGIN'] ?? '').trim();
  return {
    sessionSecret: (env['SESSION_SECRET'] ?? '').trim(),
    appOriginEnv,
    allowedOrigins: parseAllowedOrigins(appOriginEnv, {requireHttps: true}),
    databaseUrl: (env['DATABASE_URL'] ?? '').trim(),
    appEnv: (env['APP_ENV'] ?? '').trim(),
    nodeEnv: (env['NODE_ENV'] ?? '').trim(),
  };
}
