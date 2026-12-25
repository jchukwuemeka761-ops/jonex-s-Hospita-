import assert from 'node:assert/strict';
import {readdirSync, readFileSync} from 'node:fs';
import {join} from 'node:path';
import test from 'node:test';
import {PHASE1_EXPECTED_TABLES} from './index.ts';
import {
  applyMigrationsAtomically,
  type TransactionalMigrationClient,
} from './migrate.ts';
import {
  assertSafeDevelopmentTarget,
  inspectDatabaseUrl,
  isNonDestructiveSql,
} from './target-guard.ts';

const VALID_DEV_URL =
  'postgresql://fake_user:super_secret_pw_123@ep-demo-dev-pooler.eu-west-2.aws.neon.tech/jonex_dev?sslmode=require';

test('inspectDatabaseUrl never leaks credentials, usernames, or full hostnames', () => {
  const info = inspectDatabaseUrl(VALID_DEV_URL);
  assert.equal(info.configured, true);
  assert.equal(info.validUrl, true);
  assert.equal(info.isNeon, true);
  assert.equal(info.isPooler, true);
  assert.equal(info.databaseName, 'jonex_dev');
  assert.equal(info.sslMode, 'require');
  assert.match(info.endpointFingerprint, /^[0-9a-f]{12}$/);
  assert.equal(info.hostLooksDev, true);
  assert.equal(info.hostLooksProd, false);

  const serialized = JSON.stringify(info);
  assert.equal(serialized.includes('super_secret_pw_123'), false);
  assert.equal(serialized.includes('fake_user'), false);
  assert.equal(serialized.includes('ep-demo-dev-pooler'), false);
});

test('assertSafeDevelopmentTarget requires explicit APP_ENV=development, mandatory fingerprint, and rejects production', () => {
  const validFingerprint = inspectDatabaseUrl(VALID_DEV_URL).endpointFingerprint;

  // Missing APP_ENV must fail even with a dev-looking Neon URL and matching fingerprint
  assert.throws(
    () =>
      assertSafeDevelopmentTarget(VALID_DEV_URL, {
        appEnv: '',
        nodeEnv: 'development',
        expectedDevFingerprint: validFingerprint,
      }),
    /APP_ENV=development/i,
  );

  // Non-development APP_ENV must fail even with a dev-looking Neon URL and matching fingerprint
  assert.throws(
    () =>
      assertSafeDevelopmentTarget(VALID_DEV_URL, {
        appEnv: 'production',
        nodeEnv: 'development',
        expectedDevFingerprint: validFingerprint,
      }),
    /APP_ENV=development/i,
  );
  assert.throws(
    () =>
      assertSafeDevelopmentTarget(VALID_DEV_URL, {
        appEnv: 'staging',
        nodeEnv: 'development',
        expectedDevFingerprint: validFingerprint,
      }),
    /APP_ENV=development/i,
  );

  // NODE_ENV=production must always fail even when APP_ENV=development and fingerprint matches
  assert.throws(
    () =>
      assertSafeDevelopmentTarget(VALID_DEV_URL, {
        appEnv: 'development',
        nodeEnv: 'production',
        expectedDevFingerprint: validFingerprint,
      }),
    /NODE_ENV=production/i,
  );

  // Production/live/main host or DB names must fail even with matching fingerprint
  const prodUrl =
    'postgresql://user:pw@ep-prod-123.us-east-2.aws.neon.tech/hospital_prod?sslmode=require';
  assert.throws(
    () =>
      assertSafeDevelopmentTarget(prodUrl, {
        appEnv: 'development',
        nodeEnv: 'development',
        expectedDevFingerprint: inspectDatabaseUrl(prodUrl).endpointFingerprint,
      }),
    /production-looking/i,
  );
  const mainUrl =
    'postgresql://user:pw@ep-main-123.us-east-2.aws.neon.tech/neondb?sslmode=require';
  assert.throws(
    () =>
      assertSafeDevelopmentTarget(mainUrl, {
        appEnv: 'development',
        nodeEnv: 'development',
        expectedDevFingerprint: inspectDatabaseUrl(mainUrl).endpointFingerprint,
      }),
    /production-looking/i,
  );

  // Non-Neon and non-TLS must fail
  assert.throws(
    () =>
      assertSafeDevelopmentTarget(
        'postgresql://user:pw@db.example.com/hospital_dev?sslmode=require',
        {
          appEnv: 'development',
          nodeEnv: 'development',
          expectedDevFingerprint: validFingerprint,
        },
      ),
    /non-Neon/i,
  );
  assert.throws(
    () =>
      assertSafeDevelopmentTarget(
        'postgresql://user:pw@ep-demo-dev.us-east-2.aws.neon.tech/hospital_dev?sslmode=disable',
        {
          appEnv: 'development',
          nodeEnv: 'development',
          expectedDevFingerprint: validFingerprint,
        },
      ),
    /sslmode=disable/i,
  );

  // Optional db name pin must match when set
  assert.throws(
    () =>
      assertSafeDevelopmentTarget(VALID_DEV_URL, {
        appEnv: 'development',
        nodeEnv: 'development',
        expectedDevDbName: 'other_db',
        expectedDevFingerprint: validFingerprint,
      }),
    /Database name mismatch/i,
  );

  // Missing fingerprint (omitted and env unset) must fail
  const prevEnvFingerprint = process.env['EXPECTED_DEV_DB_FINGERPRINT'];
  delete process.env['EXPECTED_DEV_DB_FINGERPRINT'];
  try {
    assert.throws(
      () =>
        assertSafeDevelopmentTarget(VALID_DEV_URL, {
          appEnv: 'development',
          nodeEnv: 'development',
        }),
      /EXPECTED_DEV_DB_FINGERPRINT is required/i,
    );
  } finally {
    if (prevEnvFingerprint !== undefined) {
      process.env['EXPECTED_DEV_DB_FINGERPRINT'] = prevEnvFingerprint;
    }
  }

  // Blank / whitespace-only fingerprint must fail
  for (const blank of ['', '   ', '\t\n']) {
    assert.throws(
      () =>
        assertSafeDevelopmentTarget(VALID_DEV_URL, {
          appEnv: 'development',
          nodeEnv: 'development',
          expectedDevFingerprint: blank,
        }),
      /EXPECTED_DEV_DB_FINGERPRINT is required/i,
    );
  }

  // Invalid fingerprint format must fail (wrong length, uppercase hex, non-hex, internal space)
  for (const invalid of [
    'abc123',
    '0123456789abcdef',
    validFingerprint.toUpperCase(),
    '0123456789ag',
    '012345 789ab',
  ]) {
    assert.throws(
      () =>
        assertSafeDevelopmentTarget(VALID_DEV_URL, {
          appEnv: 'development',
          nodeEnv: 'development',
          expectedDevFingerprint: invalid,
        }),
      /12 lowercase hexadecimal/i,
    );
  }

  // Incorrect valid-format fingerprint must fail
  assert.throws(
    () =>
      assertSafeDevelopmentTarget(VALID_DEV_URL, {
        appEnv: 'development',
        nodeEnv: 'development',
        expectedDevFingerprint: validFingerprint === '000000000000' ? '111111111111' : '000000000000',
      }),
    /fingerprint mismatch/i,
  );

  // Correct matching fingerprint is accepted
  const ok = assertSafeDevelopmentTarget(VALID_DEV_URL, {
    appEnv: 'development',
    nodeEnv: 'development',
    expectedDevDbName: 'jonex_dev',
    expectedDevFingerprint: validFingerprint,
  });
  assert.equal(ok.isNeon, true);
  assert.equal(ok.endpointFingerprint, validFingerprint);
});

test('isNonDestructiveSql detects destructive statements and allows additive DDL', () => {
  assert.equal(isNonDestructiveSql('CREATE TABLE "departments" (id uuid PRIMARY KEY);').safe, true);
  assert.equal(
    isNonDestructiveSql('-- DROP TABLE comments ignored\nCREATE INDEX idx ON t(a);').safe,
    true,
  );
  assert.equal(isNonDestructiveSql('DROP TABLE "users";').safe, false);
  assert.equal(isNonDestructiveSql('TRUNCATE TABLE "appointments";').safe, false);
  assert.equal(isNonDestructiveSql('DELETE FROM "audit_logs";').safe, false);
});

test('generated Phase 1 migrations exist, are non-destructive, and cover all 12 tables', () => {
  const migrationsDir = join(process.cwd(), 'src', 'db', 'migrations');
  const sqlFiles = readdirSync(migrationsDir).filter((f) => f.endsWith('.sql'));
  assert.ok(sqlFiles.length >= 1, 'Expected at least one generated migration SQL file');

  const combinedSql = sqlFiles
    .map((file) => readFileSync(join(migrationsDir, file), 'utf8'))
    .join('\n');

  const safety = isNonDestructiveSql(combinedSql);
  assert.equal(safety.safe, true, `Found destructive SQL: ${safety.matches.join(', ')}`);

  for (const table of PHASE1_EXPECTED_TABLES) {
    assert.match(combinedSql, new RegExp(`CREATE TABLE "${table}"`, 'i'));
  }
  assert.match(combinedSql, /appointments_active_slot_uniq/);
});

test('seed script contains only synthetic demo identifiers and locked password sentinel', () => {
  const seedText = readFileSync(join(process.cwd(), 'src', 'db', 'seed.ts'), 'utf8');
  assert.match(seedText, /synthetic\.example\.invalid/);
  assert.match(seedText, /!LOCKED_PHASE2_SETUP_REQUIRED/);
  assert.match(seedText, /onConflictDoNothing/);
  assert.match(seedText, /assertSafeDevelopmentTarget/);
});

test('Phase 3A migration 0001 is additive, includes email preflight, new auth tables, and audit_logs trigger', () => {
  const migrationsDir = join(process.cwd(), 'src', 'db', 'migrations');
  const sqlText = readFileSync(join(migrationsDir, '0001_phase3_auth_security.sql'), 'utf8');
  const journal = JSON.parse(
    readFileSync(join(migrationsDir, 'meta', '_journal.json'), 'utf8'),
  ) as {entries: Array<{tag: string}>};

  assert.equal(
    journal.entries.some((e) => e.tag === '0001_phase3_auth_security'),
    true,
  );
  const safety = isNonDestructiveSql(sqlText);
  assert.equal(safety.safe, true, `Found destructive SQL: ${safety.matches.join(', ')}`);

  // Required additive columns
  assert.match(sqlText, /ADD COLUMN "must_change_password"/);
  assert.match(sqlText, /ADD COLUMN "password_changed_at"/);
  assert.match(sqlText, /ADD COLUMN "mfa_enabled"/);
  assert.match(sqlText, /ADD COLUMN "mfa_enrolled_at"/);
  assert.match(sqlText, /ADD COLUMN "last_seen_at"/);
  assert.match(sqlText, /ADD COLUMN "mfa_verified_at"/);
  assert.match(sqlText, /ADD COLUMN "auth_method"/);
  assert.match(sqlText, /sessions_auth_method_check/);

  // Required new tables
  for (const tbl of ['auth_tokens', 'user_mfa_factors', 'user_mfa_recovery_codes', 'auth_rate_limits']) {
    assert.match(sqlText, new RegExp(`CREATE TABLE "${tbl}"`, 'i'));
  }

  // Preflight check MUST appear BEFORE every DDL statement (CREATE/ALTER/FUNCTION/TRIGGER)
  const preflightPos = sqlText.indexOf('duplicate_group_count');
  assert.ok(preflightPos > -1, 'Expected duplicate-email preflight DO $$ block');
  const firstDdlMatch = sqlText.search(
    /\b(CREATE\s+TABLE|ALTER\s+TABLE|CREATE\s+(?:UNIQUE\s+)?INDEX|CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION|CREATE\s+TRIGGER)\b/i,
  );
  assert.ok(
    firstDdlMatch > preflightPos,
    'Duplicate-email preflight must appear strictly before all DDL statements',
  );

  // Append-only trigger protecting audit_logs
  assert.match(sqlText, /CREATE OR REPLACE FUNCTION "public"\."prevent_audit_log_mutation"/);
  assert.match(sqlText, /BEFORE UPDATE OR DELETE ON "public"\."audit_logs"/);
});

test('mocked applyMigrationsAtomically submits statements + ledger insert in one transaction and rolls back on error', async () => {
  interface MockCall {
    readonly text: string;
    readonly params: readonly unknown[];
  }
  const ledger: Array<{id: number; hash: string; created_at: string}> = [];
  const committedBatches: MockCall[][] = [];
  let rollbackCount = 0;
  let transactionCalls = 0;
  let failOnStatementSubstring: string | null = null;

  const mockClient: TransactionalMigrationClient = {
    async query(text) {
      if (text.includes('SELECT id, hash, created_at')) {
        return ledger as unknown as ReadonlyArray<Record<string, unknown>>;
      }
      return [];
    },
    async transaction(queriesOrFn) {
      transactionCalls += 1;
      const batch = queriesOrFn({
        query: (text, params = []) => ({text, params}) as never,
      }) as unknown as MockCall[];

      // Simulate atomic rollback if any statement in the batch fails
      const shouldFail =
        failOnStatementSubstring !== null &&
        batch.some((stmt) => stmt.text.includes(failOnStatementSubstring!));
      if (shouldFail) {
        rollbackCount += 1;
        throw new Error(`Simulated SQL failure matching "${failOnStatementSubstring}"`);
      }

      // Commit ledger insert only when entire transaction succeeds
      for (const stmt of batch) {
        if (stmt.text.includes('INSERT INTO "drizzle"."__drizzle_migrations"')) {
          ledger.push({
            id: ledger.length + 1,
            hash: String(stmt.params[0]),
            created_at: String(stmt.params[1]),
          });
        }
      }
      committedBatches.push(batch);
      return batch.map(() => []);
    },
  };

  const m0 = {
    sql: ['CREATE TABLE "t0" (id int);'],
    bps: true,
    folderMillis: 1000,
    hash: 'a'.repeat(64),
  };
  const m1 = {
    sql: ['DO $$ BEGIN END $$;', 'CREATE TABLE "t1" (id int);', 'ALTER TABLE "t1" ADD COLUMN c text;'],
    bps: true,
    folderMillis: 2000,
    hash: 'b'.repeat(64),
  };

  // Passing migrations out of order still executes oldest-first, each in one atomic transaction
  const firstRun = await applyMigrationsAtomically(mockClient, [m1, m0]);
  assert.deepEqual(firstRun.appliedHashes, [m0.hash, m1.hash]);
  assert.equal(transactionCalls, 2);
  assert.equal(ledger.length, 2);

  // Verify ALL statements of m1 + its ledger INSERT were submitted in ONE transaction call
  const m1Batch = committedBatches[1]!;
  assert.equal(m1Batch.length, 4);
  assert.match(m1Batch[0]!.text, /DO \$\$/);
  assert.match(m1Batch[1]!.text, /CREATE TABLE "t1"/);
  assert.match(m1Batch[2]!.text, /ALTER TABLE "t1"/);
  assert.match(m1Batch[3]!.text, /INSERT INTO "drizzle"\."__drizzle_migrations"/);
  assert.equal(m1Batch[3]!.params[0], m1.hash);
  assert.equal(m1Batch[3]!.params[1], m1.folderMillis);

  // Re-running skips already-applied migrations (duplicate-run prevention)
  const repeatRun = await applyMigrationsAtomically(mockClient, [m0, m1]);
  assert.deepEqual(repeatRun.appliedHashes, []);
  assert.deepEqual(repeatRun.skippedHashes, [m0.hash, m1.hash]);
  assert.equal(transactionCalls, 2);
  assert.equal(ledger.length, 2);

  // Simulated failure rolls back and leaves NO ledger entry
  const m2Fail = {
    sql: ['CREATE TABLE "t2" (id int);', 'BAD SQL BOOM;'],
    bps: true,
    folderMillis: 3000,
    hash: 'c'.repeat(64),
  };
  failOnStatementSubstring = 'BAD SQL BOOM';
  await assert.rejects(
    () => applyMigrationsAtomically(mockClient, [m0, m1, m2Fail]),
    /Simulated SQL failure/,
  );
  assert.equal(rollbackCount, 1);
  assert.equal(ledger.length, 2, 'Failed migration must NOT be recorded in ledger');
  assert.equal(ledger.some((row) => row.hash === m2Fail.hash), false);

  // Empty migration throws before opening a transaction
  const emptyMigration = {
    sql: ['   '],
    bps: true,
    folderMillis: 4000,
    hash: 'd'.repeat(64),
  };
  const txCallsBeforeEmpty = transactionCalls;
  await assert.rejects(
    () => applyMigrationsAtomically(mockClient, [emptyMigration]),
    /empty migration/i,
  );
  assert.equal(transactionCalls, txCallsBeforeEmpty);
});

test('Phase 3C-1 migration 0002 is additive, defines singleton and hashed bootstrap token tables, and passes safety guard', () => {
  const migrationsDir = join(process.cwd(), 'src', 'db', 'migrations');
  const sqlText = readFileSync(join(migrationsDir, '0002_phase3c_admin_bootstrap.sql'), 'utf8');
  const journal = JSON.parse(
    readFileSync(join(migrationsDir, 'meta', '_journal.json'), 'utf8'),
  ) as {entries: Array<{idx: number; tag: string}>};

  assert.equal(
    journal.entries.some((e) => e.idx === 2 && e.tag === '0002_phase3c_admin_bootstrap'),
    true,
  );

  // Must pass existing target-guard non-destructive SQL validator
  const safety = isNonDestructiveSql(sqlText);
  assert.equal(safety.safe, true, `Found destructive SQL: ${safety.matches.join(', ')}`);

  // Must NOT alter existing tables, auth_rate_limits, users, roles, permissions, or audit_logs
  assert.equal(/ALTER TABLE "(users|sessions|roles|permissions|user_roles|role_permissions|auth_rate_limits|auth_tokens|audit_logs)"/i.test(sqlText), false);
  assert.equal(/\bINSERT\s+INTO\b/i.test(sqlText), false);
  assert.equal(/\bDROP\s+CONSTRAINT\b/i.test(sqlText), false);

  // Required new tables & constraints
  assert.match(sqlText, /CREATE TABLE "system_initialization"/);
  assert.match(sqlText, /system_initialization_key_check/);
  assert.match(sqlText, /initial_super_admin/);
  assert.match(sqlText, /system_initialization_env_check/);
  assert.match(sqlText, /system_initialization_completed_by_user_id_users_id_fk/);

  assert.match(sqlText, /CREATE TABLE "admin_bootstrap_tokens"/);
  assert.match(sqlText, /admin_bootstrap_tokens_token_hash_unique/);
  assert.match(sqlText, /admin_bootstrap_tokens_hash_format_check/);
  assert.match(sqlText, /\^\[0-9a-f\]\{64\}\$/);
  assert.match(sqlText, /admin_bootstrap_tokens_env_check/);
  assert.match(sqlText, /admin_bootstrap_tokens_expiry_check/);
  assert.match(sqlText, /admin_bootstrap_tokens_consumed_check/);
  assert.match(sqlText, /admin_bootstrap_tokens_consumed_by_user_id_users_id_fk/);
  assert.match(sqlText, /ON DELETE set null/i);
  assert.match(sqlText, /CREATE INDEX "admin_bootstrap_tokens_active_expiry_idx"/);
  assert.match(sqlText, /WHERE "admin_bootstrap_tokens"\."consumed_at" IS NULL/);
});

test('Phase 3C-3 migration 0003 is additive, defines bootstrap_rate_limits with HMAC key CHECK, and leaves auth_rate_limits untouched', () => {
  const migrationsDir = join(process.cwd(), 'src', 'db', 'migrations');
  const sqlText = readFileSync(join(migrationsDir, '0003_phase3c_bootstrap_rate_limits.sql'), 'utf8');
  const journal = JSON.parse(
    readFileSync(join(migrationsDir, 'meta', '_journal.json'), 'utf8'),
  ) as {entries: Array<{idx: number; tag: string}>};

  assert.equal(
    journal.entries.some((e) => e.idx === 3 && e.tag === '0003_phase3c_bootstrap_rate_limits'),
    true,
  );

  const safety = isNonDestructiveSql(sqlText);
  assert.equal(safety.safe, true, `Found destructive SQL: ${safety.matches.join(', ')}`);

  // Must NOT alter auth_rate_limits or any pre-existing table
  assert.equal(/\bALTER\s+TABLE\b/i.test(sqlText), false);
  assert.equal(/\bINSERT\s+INTO\b/i.test(sqlText), false);
  assert.equal(/\bDROP\b/i.test(sqlText), false);
  assert.equal(sqlText.includes('auth_rate_limits'), false);

  // Required table, constraints, and indexes
  assert.match(sqlText, /CREATE TABLE "bootstrap_rate_limits"/);
  assert.match(sqlText, /"bucket_key" text PRIMARY KEY NOT NULL/);
  assert.match(sqlText, /bootstrap_rate_limits_key_format_check/);
  assert.match(sqlText, /\^\[0-9a-f\]\{64\}\$/);
  assert.match(sqlText, /bootstrap_rate_limits_scope_check/);
  assert.match(sqlText, /'bootstrap_ip', 'bootstrap_token'/);
  assert.match(sqlText, /bootstrap_rate_limits_attempt_non_negative/);
  assert.match(sqlText, /CREATE INDEX "bootstrap_rate_limits_window_idx"/);
  assert.match(sqlText, /CREATE INDEX "bootstrap_rate_limits_blocked_idx"/);
  assert.match(sqlText, /CREATE INDEX "bootstrap_rate_limits_updated_idx"/);
});


