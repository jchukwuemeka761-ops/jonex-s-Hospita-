import type {SqlQueryExecutor} from './rate-limit.ts';

export const AUTH_AUDIT_ACTIONS = {
  LOGIN_SUCCEEDED: 'auth.login.succeeded',
  LOGIN_FAILED: 'auth.login.failed',
  LOGIN_RATE_LIMITED: 'auth.login.rate_limited',
  LOGOUT: 'auth.logout',
  SESSION_REVOKED: 'auth.session.revoked',
  AUTHORIZATION_DENIED: 'auth.authorization.denied',
  BOOTSTRAP_SUCCEEDED: 'auth.bootstrap.succeeded',
  BOOTSTRAP_FAILED: 'auth.bootstrap.failed',
  BOOTSTRAP_RATE_LIMITED: 'auth.bootstrap.rate_limited',
  BOOTSTRAP_REJECTED_CLOSED: 'auth.bootstrap.rejected_already_completed',
} as const;

export type AuthAuditAction = (typeof AUTH_AUDIT_ACTIONS)[keyof typeof AUTH_AUDIT_ACTIONS];

export interface AuditLogWriteInput {
  readonly actorUserId: string | null;
  readonly action: AuthAuditAction;
  readonly entityType: string;
  readonly entityId?: string | null;
  readonly metadata?: Readonly<Record<string, unknown>>;
  readonly ipAddress?: string | null;
}

const SENSITIVE_KEY_PATTERN =
  /(password|passwd|secret|token|hash|csrf|cookie|authorization|recovery|totp|key)/i;

const MAX_METADATA_STRING_LENGTH = 200;

/**
 * Strips potentially sensitive keys and truncates strings before persisting metadata
 * into the append-only audit_logs table.
 */
export function sanitizeAuditMetadata(
  metadata: Readonly<Record<string, unknown>> | undefined,
): Record<string, unknown> {
  if (!metadata || typeof metadata !== 'object') {
    return {};
  }
  const clean: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(metadata)) {
    if (SENSITIVE_KEY_PATTERN.test(key)) {
      continue;
    }
    if (typeof value === 'string') {
      clean[key] = value.slice(0, MAX_METADATA_STRING_LENGTH);
    } else if (typeof value === 'number' || typeof value === 'boolean' || value === null) {
      clean[key] = value;
    } else if (Array.isArray(value)) {
      clean[key] = value
        .slice(0, 20)
        .filter((item) => typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean')
        .map((item) => (typeof item === 'string' ? item.slice(0, MAX_METADATA_STRING_LENGTH) : item));
    }
  }
  return clean;
}

export const INSERT_AUDIT_LOG_SQL = `
INSERT INTO "public"."audit_logs" (
  "actor_user_id",
  "action",
  "entity_type",
  "entity_id",
  "metadata",
  "ip_address"
)
VALUES ($1, $2, $3, $4, $5::jsonb, $6);
`;

/**
 * Appends a single immutable audit event using parameterized SQL.
 * Never performs UPDATE or DELETE (respects audit_logs_prevent_mutation_trg).
 */
export async function appendAuditLog(
  executor: SqlQueryExecutor,
  entry: AuditLogWriteInput,
): Promise<void> {
  const safeMetadata = sanitizeAuditMetadata(entry.metadata);
  const safeIp = entry.ipAddress ? entry.ipAddress.slice(0, 64) : null;
  await executor.query(INSERT_AUDIT_LOG_SQL, [
    entry.actorUserId ?? null,
    entry.action,
    entry.entityType.slice(0, 64),
    entry.entityId ? entry.entityId.slice(0, 128) : null,
    JSON.stringify(safeMetadata),
    safeIp,
  ]);
}
