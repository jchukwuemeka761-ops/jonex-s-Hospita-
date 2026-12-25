import {sql} from 'drizzle-orm';
import {
  bigint,
  boolean,
  check,
  date,
  index,
  integer,
  jsonb,
  numeric,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';

export const departments = pgTable(
  'departments',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    slug: text('slug').notNull().unique(),
    name: text('name').notNull(),
    description: text('description').notNull().default(''),
    isActive: boolean('is_active').notNull().default(true),
    createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [index('departments_active_idx').on(table.isActive)],
);

export const roles = pgTable('roles', {
  id: uuid('id').defaultRandom().primaryKey(),
  slug: text('slug').notNull().unique(),
  name: text('name').notNull(),
  description: text('description').notNull().default(''),
  isSystem: boolean('is_system').notNull().default(true),
  createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
});

export const permissions = pgTable(
  'permissions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    code: text('code').notNull().unique(),
    module: text('module').notNull(),
    description: text('description').notNull().default(''),
    createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [index('permissions_module_idx').on(table.module)],
);

export const rolePermissions = pgTable(
  'role_permissions',
  {
    roleId: uuid('role_id')
      .notNull()
      .references(() => roles.id, {onDelete: 'cascade'}),
    permissionId: uuid('permission_id')
      .notNull()
      .references(() => permissions.id, {onDelete: 'cascade'}),
    grantedAt: timestamp('granted_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    primaryKey({name: 'role_permissions_pk', columns: [table.roleId, table.permissionId]}),
    index('role_permissions_permission_idx').on(table.permissionId),
  ],
);

export const users = pgTable(
  'users',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    email: text('email').notNull().unique(),
    /**
     * Stores scrypt/Argon2id hash in Phase 2+. Null/locked sentinel accounts
     * cannot authenticate until Phase 2 password bootstrap is explicitly run.
     */
    passwordHash: text('password_hash'),
    isActive: boolean('is_active').notNull().default(true),
    isSynthetic: boolean('is_synthetic').notNull().default(false),
    failedLoginAttempts: integer('failed_login_attempts').notNull().default(0),
    lockedUntil: timestamp('locked_until', {withTimezone: true}),
    lastLoginAt: timestamp('last_login_at', {withTimezone: true}),
    mustChangePassword: boolean('must_change_password').notNull().default(false),
    passwordChangedAt: timestamp('password_changed_at', {withTimezone: true}),
    mfaEnabled: boolean('mfa_enabled').notNull().default(false),
    mfaEnrolledAt: timestamp('mfa_enrolled_at', {withTimezone: true}),
    createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    check('users_failed_attempts_non_negative', sql`${table.failedLoginAttempts} >= 0`),
    index('users_active_idx').on(table.isActive),
    uniqueIndex('users_email_lower_uniq').on(sql`lower(${table.email})`),
  ],
);

export const userRoles = pgTable(
  'user_roles',
  {
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, {onDelete: 'cascade'}),
    roleId: uuid('role_id')
      .notNull()
      .references(() => roles.id, {onDelete: 'restrict'}),
    assignedByUserId: uuid('assigned_by_user_id').references(() => users.id, {
      onDelete: 'set null',
    }),
    assignedAt: timestamp('assigned_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    primaryKey({name: 'user_roles_pk', columns: [table.userId, table.roleId]}),
    index('user_roles_role_idx').on(table.roleId),
  ],
);

export const staffProfiles = pgTable(
  'staff_profiles',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .unique()
      .references(() => users.id, {onDelete: 'cascade'}),
    employeeCode: text('employee_code').notNull().unique(),
    firstName: text('first_name').notNull(),
    lastName: text('last_name').notNull(),
    phone: text('phone'),
    departmentId: uuid('department_id')
      .notNull()
      .references(() => departments.id, {onDelete: 'restrict'}),
    jobTitle: text('job_title').notNull(),
    employmentStatus: text('employment_status').notNull().default('active'),
    isSynthetic: boolean('is_synthetic').notNull().default(false),
    createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    check(
      'staff_employment_status_check',
      sql`${table.employmentStatus} IN ('active', 'on_leave', 'suspended', 'inactive')`,
    ),
    index('staff_profiles_department_idx').on(table.departmentId),
    index('staff_profiles_name_idx').on(table.lastName, table.firstName),
  ],
);

export const doctorProfiles = pgTable(
  'doctor_profiles',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    staffProfileId: uuid('staff_profile_id')
      .notNull()
      .unique()
      .references(() => staffProfiles.id, {onDelete: 'cascade'}),
    slug: text('slug').notNull().unique(),
    credentials: text('credentials').notNull(),
    specialty: text('specialty').notNull(),
    category: text('category').notNull(),
    licenseNumber: text('license_number'),
    languages: text('languages').array().notNull().default(sql`ARRAY[]::text[]`),
    clinicHours: text('clinic_hours').notNull().default(''),
    bio: text('bio').notNull().default(''),
    primaryServiceSlug: text('primary_service_slug'),
    isPublic: boolean('is_public').notNull().default(false),
    createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    check(
      'doctor_category_check',
      sql`${table.category} IN ('surgery', 'checkup', 'diagnostic', 'maternity', 'specialty')`,
    ),
    index('doctor_profiles_category_public_idx').on(table.category, table.isPublic),
  ],
);

export const sessions = pgTable(
  'sessions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, {onDelete: 'cascade'}),
    /** SHA-256 hex digest of an opaque 256-bit random token. Never store raw tokens. */
    tokenHash: text('token_hash').notNull().unique(),
    expiresAt: timestamp('expires_at', {withTimezone: true}).notNull(),
    revokedAt: timestamp('revoked_at', {withTimezone: true}),
    ipAddress: text('ip_address'),
    userAgent: text('user_agent'),
    lastSeenAt: timestamp('last_seen_at', {withTimezone: true}).defaultNow().notNull(),
    mfaVerifiedAt: timestamp('mfa_verified_at', {withTimezone: true}),
    authMethod: text('auth_method').notNull().default('password'),
    createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    check(
      'sessions_auth_method_check',
      sql`${table.authMethod} IN ('password', 'password_totp', 'recovery_code')`,
    ),
    index('sessions_user_expires_idx').on(table.userId, table.expiresAt),
    index('sessions_active_expiry_idx')
      .on(table.expiresAt)
      .where(sql`${table.revokedAt} IS NULL`),
  ],
);

export const auditLogs = pgTable(
  'audit_logs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    actorUserId: uuid('actor_user_id').references(() => users.id, {onDelete: 'set null'}),
    action: text('action').notNull(),
    entityType: text('entity_type').notNull(),
    entityId: text('entity_id'),
    metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
    ipAddress: text('ip_address'),
    createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    index('audit_logs_entity_created_idx').on(table.entityType, table.entityId, table.createdAt),
    index('audit_logs_actor_created_idx').on(table.actorUserId, table.createdAt),
    index('audit_logs_created_idx').on(table.createdAt),
  ],
);

export const clinicalServices = pgTable(
  'clinical_services',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    slug: text('slug').notNull().unique(),
    departmentId: uuid('department_id')
      .notNull()
      .references(() => departments.id, {onDelete: 'restrict'}),
    category: text('category').notNull(),
    categoryLabel: text('category_label').notNull(),
    title: text('title').notNull(),
    summary: text('summary').notNull().default(''),
    durationMinutes: integer('duration_minutes').notNull(),
    feeMinNgn: numeric('fee_min_ngn', {precision: 12, scale: 2}),
    feeMaxNgn: numeric('fee_max_ngn', {precision: 12, scale: 2}),
    feeRangeLabel: text('fee_range_label').notNull().default(''),
    requiresReferral: boolean('requires_referral').notNull().default(false),
    confirmOnSiteByPhone: boolean('confirm_on_site_by_phone').notNull().default(false),
    leadDoctorId: uuid('lead_doctor_id').references(() => doctorProfiles.id, {
      onDelete: 'set null',
    }),
    preVisitNote: text('pre_visit_note').notNull().default(''),
    isPublic: boolean('is_public').notNull().default(true),
    isActive: boolean('is_active').notNull().default(true),
    createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    check(
      'clinical_services_category_check',
      sql`${table.category} IN ('surgery', 'checkup', 'diagnostic', 'maternity', 'specialty')`,
    ),
    check('clinical_services_duration_positive', sql`${table.durationMinutes} > 0`),
    check(
      'clinical_services_fee_bounds_check',
      sql`(${table.feeMinNgn} IS NULL OR ${table.feeMinNgn} >= 0) AND (${table.feeMaxNgn} IS NULL OR ${table.feeMinNgn} IS NULL OR ${table.feeMaxNgn} >= ${table.feeMinNgn})`,
    ),
    index('clinical_services_dept_idx').on(table.departmentId),
    index('clinical_services_public_active_idx').on(table.category, table.isPublic, table.isActive),
  ],
);

export const appointments = pgTable(
  'appointments',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    referenceCode: text('reference_code').notNull().unique(),
    serviceId: uuid('service_id')
      .notNull()
      .references(() => clinicalServices.id, {onDelete: 'restrict'}),
    doctorId: uuid('doctor_id').references(() => doctorProfiles.id, {onDelete: 'set null'}),
    scheduledDate: date('scheduled_date').notNull(),
    timeSlot: text('time_slot').notNull(),
    visitMode: text('visit_mode').notNull().default('In-Person at Ogbor Hill'),
    status: text('status').notNull().default('Confirmed'),
    source: text('source').notNull().default('public_web'),
    contactName: text('contact_name').notNull(),
    contactPhone: text('contact_phone').notNull(),
    contactEmail: text('contact_email').notNull(),
    ageGroup: text('age_group').notNull().default('Adult (18–64)'),
    paymentMethod: text('payment_method').notNull().default('Front Desk Settlement'),
    clinicalNotes: text('clinical_notes').notNull().default(''),
    consentRecorded: boolean('consent_recorded').notNull().default(false),
    consentAt: timestamp('consent_at', {withTimezone: true}),
    isSynthetic: boolean('is_synthetic').notNull().default(false),
    createdByUserId: uuid('created_by_user_id').references(() => users.id, {
      onDelete: 'set null',
    }),
    archivedAt: timestamp('archived_at', {withTimezone: true}),
    createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    check(
      'appointments_visit_mode_check',
      sql`${table.visitMode} IN ('In-Person at Ogbor Hill', 'Pre-Visit Phone Triage')`,
    ),
    check(
      'appointments_status_check',
      sql`${table.status} IN ('Confirmed', 'Rescheduled', 'CheckedIn', 'Completed', 'Cancelled', 'NoShow')`,
    ),
    check(
      'appointments_source_check',
      sql`${table.source} IN ('public_web', 'staff_portal', 'phone_desk')`,
    ),
    check(
      'appointments_payment_method_check',
      sql`${table.paymentMethod} IN ('Credit or Debit Card', 'NFC Mobile Payment', 'Front Desk Settlement')`,
    ),
    uniqueIndex('appointments_active_slot_uniq')
      .on(table.serviceId, table.scheduledDate, table.timeSlot)
      .where(
        sql`${table.status} IN ('Confirmed', 'Rescheduled', 'CheckedIn') AND ${table.archivedAt} IS NULL`,
      ),
    index('appointments_date_status_idx').on(table.scheduledDate, table.status),
    index('appointments_doctor_date_idx').on(table.doctorId, table.scheduledDate),
  ],
);

export const authTokens = pgTable(
  'auth_tokens',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, {onDelete: 'cascade'}),
    purpose: text('purpose').notNull(),
    /** SHA-256 hex digest of an opaque 256-bit single-use token. Never store raw tokens. */
    tokenHash: text('token_hash').notNull().unique(),
    expiresAt: timestamp('expires_at', {withTimezone: true}).notNull(),
    consumedAt: timestamp('consumed_at', {withTimezone: true}),
    createdByUserId: uuid('created_by_user_id').references(() => users.id, {
      onDelete: 'set null',
    }),
    createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    check(
      'auth_tokens_purpose_check',
      sql`${table.purpose} IN ('password_reset', 'staff_invite')`,
    ),
    index('auth_tokens_user_purpose_idx').on(table.userId, table.purpose),
    index('auth_tokens_active_expiry_idx')
      .on(table.expiresAt)
      .where(sql`${table.consumedAt} IS NULL`),
  ],
);

export const userMfaFactors = pgTable('user_mfa_factors', {
  id: uuid('id').defaultRandom().primaryKey(),
  userId: uuid('user_id')
    .notNull()
    .unique()
    .references(() => users.id, {onDelete: 'cascade'}),
  /** AES-256-GCM encrypted TOTP secret payload. Key is stored only in server secrets. */
  secretCiphertext: text('secret_ciphertext').notNull(),
  secretIv: text('secret_iv').notNull(),
  secretAuthTag: text('secret_auth_tag').notNull(),
  lastUsedStep: bigint('last_used_step', {mode: 'number'}),
  verifiedAt: timestamp('verified_at', {withTimezone: true}),
  createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
  updatedAt: timestamp('updated_at', {withTimezone: true}).defaultNow().notNull(),
});

export const userMfaRecoveryCodes = pgTable(
  'user_mfa_recovery_codes',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, {onDelete: 'cascade'}),
    /** SHA-256 hex digest of a normalized single-use recovery code. */
    codeHash: text('code_hash').notNull().unique(),
    usedAt: timestamp('used_at', {withTimezone: true}),
    createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    index('user_mfa_recovery_codes_user_unused_idx')
      .on(table.userId)
      .where(sql`${table.usedAt} IS NULL`),
  ],
);

export const authRateLimits = pgTable(
  'auth_rate_limits',
  {
    /** HMAC-SHA256 hex digest of scope + client IP and/or normalized email (never raw PII). */
    bucketKey: text('bucket_key').primaryKey(),
    scope: text('scope').notNull(),
    attemptCount: integer('attempt_count').notNull().default(0),
    windowStartedAt: timestamp('window_started_at', {withTimezone: true}).defaultNow().notNull(),
    blockedUntil: timestamp('blocked_until', {withTimezone: true}),
    updatedAt: timestamp('updated_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    check(
      'auth_rate_limits_scope_check',
      sql`${table.scope} IN ('login_ip', 'login_ip_account', 'login_account', 'mfa_ip', 'mfa_user', 'reset_ip', 'reset_account')`,
    ),
    check('auth_rate_limits_attempt_non_negative', sql`${table.attemptCount} >= 0`),
    index('auth_rate_limits_window_idx').on(table.windowStartedAt),
    index('auth_rate_limits_blocked_idx')
      .on(table.blockedUntil)
      .where(sql`${table.blockedUntil} IS NOT NULL`),
  ],
);

export const systemInitialization = pgTable(
  'system_initialization',
  {
    key: text('key').primaryKey(),
    completedAt: timestamp('completed_at', {withTimezone: true}).defaultNow().notNull(),
    completedByUserId: uuid('completed_by_user_id').references(() => users.id, {
      onDelete: 'set null',
    }),
    environment: text('environment').notNull(),
  },
  (table) => [
    check('system_initialization_key_check', sql`${table.key} = 'initial_super_admin'`),
    check(
      'system_initialization_env_check',
      sql`${table.environment} IN ('development', 'staging', 'production')`,
    ),
  ],
);

export const adminBootstrapTokens = pgTable(
  'admin_bootstrap_tokens',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    /** Lowercase 64-char SHA-256 hex digest only. Plaintext bootstrap tokens are never stored. */
    tokenHash: text('token_hash').notNull().unique(),
    expiresAt: timestamp('expires_at', {withTimezone: true}).notNull(),
    consumedAt: timestamp('consumed_at', {withTimezone: true}),
    consumedByUserId: uuid('consumed_by_user_id').references(() => users.id, {
      onDelete: 'set null',
    }),
    environment: text('environment').notNull(),
    createdAt: timestamp('created_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    check('admin_bootstrap_tokens_hash_format_check', sql`${table.tokenHash} ~ '^[0-9a-f]{64}$'`),
    check(
      'admin_bootstrap_tokens_env_check',
      sql`${table.environment} IN ('development', 'staging', 'production')`,
    ),
    check('admin_bootstrap_tokens_expiry_check', sql`${table.expiresAt} > ${table.createdAt}`),
    check(
      'admin_bootstrap_tokens_consumed_check',
      sql`${table.consumedAt} IS NULL OR ${table.consumedAt} >= ${table.createdAt}`,
    ),
    index('admin_bootstrap_tokens_active_expiry_idx')
      .on(table.expiresAt)
      .where(sql`${table.consumedAt} IS NULL`),
  ],
);

export const bootstrapRateLimits = pgTable(
  'bootstrap_rate_limits',
  {
    /** HMAC-SHA256 hex digest only (never raw IP addresses or raw bootstrap tokens). */
    bucketKey: text('bucket_key').primaryKey(),
    scope: text('scope').notNull(),
    attemptCount: integer('attempt_count').notNull().default(0),
    windowStartedAt: timestamp('window_started_at', {withTimezone: true}).defaultNow().notNull(),
    blockedUntil: timestamp('blocked_until', {withTimezone: true}),
    updatedAt: timestamp('updated_at', {withTimezone: true}).defaultNow().notNull(),
  },
  (table) => [
    check(
      'bootstrap_rate_limits_key_format_check',
      sql`${table.bucketKey} ~ '^[0-9a-f]{64}$'`,
    ),
    check(
      'bootstrap_rate_limits_scope_check',
      sql`${table.scope} IN ('bootstrap_ip', 'bootstrap_token')`,
    ),
    check('bootstrap_rate_limits_attempt_non_negative', sql`${table.attemptCount} >= 0`),
    index('bootstrap_rate_limits_window_idx').on(table.windowStartedAt),
    index('bootstrap_rate_limits_blocked_idx')
      .on(table.blockedUntil)
      .where(sql`${table.blockedUntil} IS NOT NULL`),
    index('bootstrap_rate_limits_updated_idx').on(table.updatedAt),
  ],
);

export const schema = {
  departments,
  roles,
  permissions,
  rolePermissions,
  users,
  userRoles,
  staffProfiles,
  doctorProfiles,
  sessions,
  auditLogs,
  clinicalServices,
  appointments,
  authTokens,
  userMfaFactors,
  userMfaRecoveryCodes,
  authRateLimits,
  systemInitialization,
  adminBootstrapTokens,
  bootstrapRateLimits,
};
