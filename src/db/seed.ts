import {resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {eq} from 'drizzle-orm';
import {getDb} from './index.ts';
import {
  appointments,
  auditLogs,
  clinicalServices,
  departments,
  doctorProfiles,
  permissions,
  rolePermissions,
  roles,
  staffProfiles,
  userRoles,
  users,
} from './schema.ts';
import {assertSafeDevelopmentTarget} from './target-guard.ts';

/**
 * Repeatable, idempotent Phase 1 development seed script.
 * - Verifies DATABASE_URL targets a non-production Neon PostgreSQL database.
 * - Inserts strictly SYNTHETIC demonstration records only (zero real patient data).
 * - Uses no usable login passwords (sentinel locked hash until Phase 2 auth bootstrap).
 */

const SYNTHETIC_LOCKED_PASSWORD_SENTINEL = '!LOCKED_PHASE2_SETUP_REQUIRED';

const SEED_DEPARTMENTS = [
  {slug: 'general-surgery', name: 'General Surgery', description: 'Surgical consultations, pre-op clearance, and orthopedics.'},
  {slug: 'internal-medicine', name: 'Internal Medicine', description: 'Executive physicals, adult checkups, and chronic care.'},
  {slug: 'diagnostics-lab', name: 'Diagnostics & Laboratory', description: 'Blood panels, pathology coordination, ECG, and ultrasound.'},
  {slug: 'obstetrics-gynecology', name: 'Obstetrics & Gynecology', description: 'Antenatal care, labor & delivery, and women’s wellness.'},
  {slug: 'pediatrics', name: 'Pediatrics', description: 'Infant growth tracking, immunizations, and child clinics.'},
  {slug: 'dental-care', name: 'Dental Care', description: 'Preventive oral health and visiting dental consultations.'},
  {slug: 'administration', name: 'Administration & Patient Access', description: 'Reception, medical records, billing, and governance.'},
] as const;

const SEED_ROLES = [
  {slug: 'super_admin', name: 'Super Administrator', description: 'Full system configuration, RBAC, and audit oversight.'},
  {slug: 'hospital_admin', name: 'Hospital Administrator', description: 'Operations, staff directory, scheduling, and reports.'},
  {slug: 'doctor', name: 'Doctor', description: 'Clinical encounters, notes, orders, and own schedules.'},
  {slug: 'nurse', name: 'Nurse', description: 'Triage, vitals, ward support, and appointment coordination.'},
  {slug: 'receptionist', name: 'Receptionist', description: 'Front-desk check-in, registration, and appointment booking.'},
  {slug: 'pharmacist', name: 'Pharmacist', description: 'Medication inventory, prescriptions, and dispensing.'},
  {slug: 'lab_staff', name: 'Laboratory Staff', description: 'Specimen processing, test entry, and result verification.'},
  {slug: 'accountant', name: 'Accountant', description: 'Invoices, payment records, receipts, and financial reports.'},
] as const;

const SEED_PERMISSIONS = [
  {code: 'patients:read', module: 'patients', description: 'View patient demographics.'},
  {code: 'patients:write', module: 'patients', description: 'Register or update patient demographics.'},
  {code: 'emr:read', module: 'emr', description: 'Read electronic medical records.'},
  {code: 'emr:write', module: 'emr', description: 'Create/update clinical notes and encounters.'},
  {code: 'appointments:read', module: 'appointments', description: 'View scheduled appointments.'},
  {code: 'appointments:write', module: 'appointments', description: 'Create, reschedule, or cancel appointments.'},
  {code: 'staff:read', module: 'staff', description: 'View staff and doctor directory.'},
  {code: 'staff:write', module: 'staff', description: 'Manage staff and doctor records.'},
  {code: 'pharmacy:read', module: 'pharmacy', description: 'View pharmacy catalog and prescriptions.'},
  {code: 'pharmacy:write', module: 'pharmacy', description: 'Manage inventory and dispense prescriptions.'},
  {code: 'lab:read', module: 'lab', description: 'View laboratory orders and verified results.'},
  {code: 'lab:write', module: 'lab', description: 'Process specimens and verify lab results.'},
  {code: 'billing:read', module: 'billing', description: 'View invoices, estimates, and receipts.'},
  {code: 'billing:write', module: 'billing', description: 'Record payments and manage invoices.'},
  {code: 'reports:read', module: 'reports', description: 'View role-scoped operational reports.'},
  {code: 'audit:read', module: 'audit', description: 'View append-only system audit logs.'},
  {code: 'settings:write', module: 'settings', description: 'Manage system settings and RBAC roles.'},
] as const;

const ROLE_PERMISSION_MAP: Record<string, readonly string[]> = {
  super_admin: SEED_PERMISSIONS.map((p) => p.code),
  hospital_admin: [
    'patients:read',
    'appointments:read',
    'appointments:write',
    'staff:read',
    'staff:write',
    'pharmacy:read',
    'lab:read',
    'billing:read',
    'reports:read',
    'audit:read',
  ],
  doctor: ['patients:read', 'emr:read', 'emr:write', 'appointments:read', 'appointments:write', 'pharmacy:read', 'lab:read', 'reports:read'],
  nurse: ['patients:read', 'patients:write', 'emr:read', 'appointments:read', 'appointments:write', 'pharmacy:read', 'lab:read', 'reports:read'],
  receptionist: ['patients:read', 'patients:write', 'appointments:read', 'appointments:write', 'staff:read', 'billing:write', 'reports:read'],
  pharmacist: ['patients:read', 'pharmacy:read', 'pharmacy:write', 'billing:read', 'reports:read'],
  lab_staff: ['patients:read', 'lab:read', 'lab:write', 'billing:read', 'reports:read'],
  accountant: ['patients:read', 'appointments:read', 'billing:read', 'billing:write', 'reports:read'],
};

const SEED_SYNTHETIC_STAFF = [
  {
    email: 'demo.admin@synthetic.example.invalid',
    employeeCode: 'DEMO-ADM-001',
    firstName: 'Demo',
    lastName: 'Administrator',
    departmentSlug: 'administration',
    jobTitle: 'System Administrator (Synthetic Demo)',
    roleSlug: 'super_admin',
    doctor: null,
  },
  {
    email: 'demo.surgeon@synthetic.example.invalid',
    employeeCode: 'DEMO-DOC-001',
    firstName: 'Adaeze',
    lastName: 'Sample-Surgeon',
    departmentSlug: 'general-surgery',
    jobTitle: 'Consultant Surgeon (Synthetic Demo)',
    roleSlug: 'doctor',
    doctor: {
      slug: 'demo-general-surgeon',
      credentials: 'MBBS, FWACS (Demo)',
      specialty: 'General Surgery',
      category: 'surgery',
      languages: ['English', 'Igbo'],
      clinicHours: 'Mon – Fri · 8:30 AM – 4:00 PM',
      bio: 'Synthetic demonstration surgeon profile for Phase 1 database testing.',
      primaryServiceSlug: 'demo-general-surgery-consult',
    },
  },
  {
    email: 'demo.physician@synthetic.example.invalid',
    employeeCode: 'DEMO-DOC-002',
    firstName: 'Emeka',
    lastName: 'Sample-Physician',
    departmentSlug: 'internal-medicine',
    jobTitle: 'Internal Medicine Consultant (Synthetic Demo)',
    roleSlug: 'doctor',
    doctor: {
      slug: 'demo-internal-medicine',
      credentials: 'MBBS, FMCP (Demo)',
      specialty: 'Internal Medicine',
      category: 'checkup',
      languages: ['English', 'Igbo'],
      clinicHours: 'Mon – Sat · 8:00 AM – 4:30 PM',
      bio: 'Synthetic demonstration physician profile for Phase 1 database testing.',
      primaryServiceSlug: 'demo-adult-health-checkup',
    },
  },
  {
    email: 'demo.reception@synthetic.example.invalid',
    employeeCode: 'DEMO-REC-001',
    firstName: 'Ngozi',
    lastName: 'Sample-Desk',
    departmentSlug: 'administration',
    jobTitle: 'Front Desk Coordinator (Synthetic Demo)',
    roleSlug: 'receptionist',
    doctor: null,
  },
] as const;

const SEED_SERVICES = [
  {
    slug: 'demo-general-surgery-consult',
    departmentSlug: 'general-surgery',
    category: 'surgery',
    categoryLabel: 'Surgery',
    title: 'General Surgery Consultation (Demo)',
    summary: 'Synthetic demonstration surgical evaluation service.',
    durationMinutes: 45,
    feeMinNgn: '15000.00',
    feeMaxNgn: '25000.00',
    feeRangeLabel: '₦15,000 – ₦25,000',
    requiresReferral: false,
    confirmOnSiteByPhone: true,
    leadDoctorSlug: 'demo-general-surgeon',
    preVisitNote: 'Bring prior reports and medication list (synthetic demo instruction).',
  },
  {
    slug: 'demo-adult-health-checkup',
    departmentSlug: 'internal-medicine',
    category: 'checkup',
    categoryLabel: 'Checkups',
    title: 'Executive & Adult Health Checkup (Demo)',
    summary: 'Synthetic demonstration adult preventive checkup.',
    durationMinutes: 35,
    feeMinNgn: '10000.00',
    feeMaxNgn: '18000.00',
    feeRangeLabel: '₦10,000 – ₦18,000',
    requiresReferral: false,
    confirmOnSiteByPhone: false,
    leadDoctorSlug: 'demo-internal-medicine',
    preVisitNote: 'Arrive 15 minutes early for triage (synthetic demo instruction).',
  },
  {
    slug: 'demo-blood-panel',
    departmentSlug: 'diagnostics-lab',
    category: 'diagnostic',
    categoryLabel: 'Diagnostic Tests',
    title: 'Complete Blood Count & Malaria Panel (Demo)',
    summary: 'Synthetic demonstration diagnostic laboratory test.',
    durationMinutes: 20,
    feeMinNgn: '8500.00',
    feeMaxNgn: '24000.00',
    feeRangeLabel: '₦8,500 – ₦24,000',
    requiresReferral: false,
    confirmOnSiteByPhone: true,
    leadDoctorSlug: null,
    preVisitNote: '8–10 hours fasting required (synthetic demo instruction).',
  },
] as const;

export async function runSeed(): Promise<void> {
  const target = assertSafeDevelopmentTarget(process.env['DATABASE_URL'], {
    appEnv: process.env['APP_ENV'],
    nodeEnv: process.env['NODE_ENV'],
    expectedDevDbName: process.env['EXPECTED_DEV_DB_NAME'],
    expectedDevFingerprint: process.env['EXPECTED_DEV_DB_FINGERPRINT'],
  });
  console.log(
    `[db:seed] Verified dev Neon target suffix="${target.hostSuffix}" db="${target.databaseName}" fp="${target.endpointFingerprint}" ssl="${target.sslMode || 'default'}"`,
  );

  const db = getDb();

  await db.insert(departments).values([...SEED_DEPARTMENTS]).onConflictDoNothing({target: departments.slug});
  await db.insert(roles).values([...SEED_ROLES]).onConflictDoNothing({target: roles.slug});
  await db.insert(permissions).values([...SEED_PERMISSIONS]).onConflictDoNothing({target: permissions.code});

  const deptRows = await db.select().from(departments);
  const roleRows = await db.select().from(roles);
  const permRows = await db.select().from(permissions);

  const deptIdBySlug = new Map(deptRows.map((d) => [d.slug, d.id]));
  const roleIdBySlug = new Map(roleRows.map((r) => [r.slug, r.id]));
  const permIdByCode = new Map(permRows.map((p) => [p.code, p.id]));

  const rpValues: Array<{roleId: string; permissionId: string}> = [];
  for (const [roleSlug, codes] of Object.entries(ROLE_PERMISSION_MAP)) {
    const roleId = roleIdBySlug.get(roleSlug);
    if (!roleId) continue;
    for (const code of codes) {
      const permissionId = permIdByCode.get(code);
      if (permissionId) {
        rpValues.push({roleId, permissionId});
      }
    }
  }
  if (rpValues.length > 0) {
    await db.insert(rolePermissions).values(rpValues).onConflictDoNothing();
  }

  const doctorIdBySlug = new Map<string, string>();
  for (const member of SEED_SYNTHETIC_STAFF) {
    await db
      .insert(users)
      .values({
        email: member.email,
        passwordHash: SYNTHETIC_LOCKED_PASSWORD_SENTINEL,
        isActive: true,
        isSynthetic: true,
      })
      .onConflictDoNothing({target: users.email});

    const [userRow] = await db.select().from(users).where(eq(users.email, member.email)).limit(1);
    const roleId = roleIdBySlug.get(member.roleSlug);
    const departmentId = deptIdBySlug.get(member.departmentSlug);
    if (!userRow || !roleId || !departmentId) continue;

    await db.insert(userRoles).values({userId: userRow.id, roleId}).onConflictDoNothing();

    await db
      .insert(staffProfiles)
      .values({
        userId: userRow.id,
        employeeCode: member.employeeCode,
        firstName: member.firstName,
        lastName: member.lastName,
        phone: '+234 800 000 0000',
        departmentId,
        jobTitle: member.jobTitle,
        employmentStatus: 'active',
        isSynthetic: true,
      })
      .onConflictDoNothing({target: staffProfiles.employeeCode});

    if (member.doctor) {
      const [staffRow] = await db
        .select()
        .from(staffProfiles)
        .where(eq(staffProfiles.employeeCode, member.employeeCode))
        .limit(1);
      if (staffRow) {
        await db
          .insert(doctorProfiles)
          .values({
            staffProfileId: staffRow.id,
            slug: member.doctor.slug,
            credentials: member.doctor.credentials,
            specialty: member.doctor.specialty,
            category: member.doctor.category,
            licenseNumber: 'DEMO-MDCN-0000',
            languages: [...member.doctor.languages],
            clinicHours: member.doctor.clinicHours,
            bio: member.doctor.bio,
            primaryServiceSlug: member.doctor.primaryServiceSlug,
            isPublic: false,
          })
          .onConflictDoNothing({target: doctorProfiles.slug});

        const [docRow] = await db
          .select()
          .from(doctorProfiles)
          .where(eq(doctorProfiles.slug, member.doctor.slug))
          .limit(1);
        if (docRow) {
          doctorIdBySlug.set(docRow.slug, docRow.id);
        }
      }
    }
  }

  for (const svc of SEED_SERVICES) {
    const departmentId = deptIdBySlug.get(svc.departmentSlug);
    if (!departmentId) continue;
    await db
      .insert(clinicalServices)
      .values({
        slug: svc.slug,
        departmentId,
        category: svc.category,
        categoryLabel: svc.categoryLabel,
        title: svc.title,
        summary: svc.summary,
        durationMinutes: svc.durationMinutes,
        feeMinNgn: svc.feeMinNgn,
        feeMaxNgn: svc.feeMaxNgn,
        feeRangeLabel: svc.feeRangeLabel,
        requiresReferral: svc.requiresReferral,
        confirmOnSiteByPhone: svc.confirmOnSiteByPhone,
        leadDoctorId: svc.leadDoctorSlug ? (doctorIdBySlug.get(svc.leadDoctorSlug) ?? null) : null,
        preVisitNote: svc.preVisitNote,
        isPublic: false,
        isActive: true,
      })
      .onConflictDoNothing({target: clinicalServices.slug});
  }

  const [demoCheckup] = await db
    .select()
    .from(clinicalServices)
    .where(eq(clinicalServices.slug, 'demo-adult-health-checkup'))
    .limit(1);

  if (demoCheckup) {
    const tomorrow = new Date(Date.now() + 86_400_000).toISOString().slice(0, 10);
    await db
      .insert(appointments)
      .values({
        referenceCode: 'JNX-DEMO-0001',
        serviceId: demoCheckup.id,
        doctorId: doctorIdBySlug.get('demo-internal-medicine') ?? null,
        scheduledDate: tomorrow,
        timeSlot: '10:30 AM',
        visitMode: 'In-Person at Ogbor Hill',
        status: 'Confirmed',
        source: 'staff_portal',
        contactName: 'Synthetic Demo Visitor',
        contactPhone: '+234 800 000 0001',
        contactEmail: 'demo.visitor@synthetic.example.invalid',
        ageGroup: 'Adult (18–64)',
        paymentMethod: 'Front Desk Settlement',
        clinicalNotes: 'SYNTHETIC DEMO RECORD ONLY — no real patient information.',
        consentRecorded: true,
        consentAt: new Date(),
        isSynthetic: true,
      })
      .onConflictDoNothing({target: appointments.referenceCode});
  }

  const existingSeedAudit = await db
    .select()
    .from(auditLogs)
    .where(eq(auditLogs.entityId, 'phase1-synthetic-seed-v1'))
    .limit(1);

  if (existingSeedAudit.length === 0) {
    await db.insert(auditLogs).values({
      actorUserId: null,
      action: 'database.seed.completed',
      entityType: 'system_seed',
      entityId: 'phase1-synthetic-seed-v1',
      metadata: {syntheticOnly: true, phase: 'phase-1'},
    });
  }

  console.log('[db:seed] Idempotent synthetic seed completed cleanly.');
}

const isDirectExecution =
  Boolean(process.argv[1]) && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  runSeed().catch((err: unknown) => {
    const message = err instanceof Error ? err.message : String(err);
    console.error(
      '[db:seed] Failed:',
      message.replace(/postgres(?:ql)?:\/\/[^\s'"]+/gi, '[REDACTED_DATABASE_URL]'),
    );
    process.exit(1);
  });
}
