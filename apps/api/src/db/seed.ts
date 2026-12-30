import { mkdirSync, writeFileSync } from 'node:fs';
import { Keyring, providerFromEnv } from '../services/keys.ts';
import { dirname } from 'node:path';
import { randomBytes } from 'node:crypto';
import { ROLE_PERMISSIONS, type RoleKey } from '@dnb/shared';
import type { Config } from '../config.ts';
import { SCHEMA_LOCK, type Db } from './index.ts';
import { AuditLog } from '../lib/audit.ts';
import { asOwner } from './auditRetention.ts';
import { hashPassword, newToken, newTotpSecret, sha256 } from '../lib/crypto.ts';
import { evaluatePosture, DEFAULT_POSTURE_PROFILE } from '@dnb/policy';

const ROLE_META: Record<RoleKey, [string, string]> = {
  super_admin: ['Super admin', 'Full control, including tenant settings and granting super admin.'],
  security_admin: ['Security admin', 'Manage users, apps, connectors, policies, devices and identity providers.'],
  app_owner: [
    'Application owner',
    'Register and manage owned apps, request policies, review access logs for owned apps.',
  ],
  auditor: ['Auditor', 'Read-only access to configuration and audit logs.'],
  user: ['User', 'Use the portal to access permitted applications.'],
};

/** Built-in roles are reference data; always upserted (also outside demo mode). */
export async function ensureRoles(db: Db) {
  await asOwner(db, async (t) => {
    for (const [key, perms] of Object.entries(ROLE_PERMISSIONS)) {
      const [name, description] = ROLE_META[key as RoleKey];
      await t.query(
        `INSERT INTO roles (key, name, description, permissions) VALUES ($1,$2,$3,$4) ON CONFLICT (key) DO UPDATE SET name = $2, description = $3, permissions = $4`,
        [key, name, description, JSON.stringify(perms)],
      );
    }
  });
}

/** Fixed, clearly-local demo credentials (documented in README / docs/demo-walkthrough.md). */
export const DEMO_PASSWORD = 'demo-only-Passw0rd!';
export const DEMO_DOMAIN = 'demo.dnb.local';

export async function seedDemo(db: Db, config: Config, opts: { writeFiles?: boolean } = {}) {
  await ensureRoles(db);
  if (await db.one(`SELECT 1 FROM tenants WHERE slug = 'demo'`)) return { created: false, summary: {} };
  // All or nothing (a crash half-way must not leave a partial demo tenant that is never repaired), and
  // once across replicas starting together.
  const seeded = await db.tx(async (t) => {
    await t.query(SCHEMA_LOCK);
    if (await t.one(`SELECT 1 FROM tenants WHERE slug = 'demo'`)) return null;
    const keys = new Keyring(t, providerFromEnv(config.encryptionKey));
    const audit = new AuditLog(t);
    const T = 'tnt_demo0000000000000000000000000';
    const sys = { tenantId: T, actor: { type: 'system' as const, label: 'demo-seed' } };
    await t.query(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Acme Corp (demo)', 'demo')`, [T]);
    // Users with the demo email domain are routed to this tenant at sign-in (multi-tenant routing).
    await t.query(
      `INSERT INTO tenant_domains (tenant_id, domain, verification_token, verified_at, verified_by) VALUES ($1, $2, 'seeded', now(), 'seed') ON CONFLICT DO NOTHING`,
      [T, DEMO_DOMAIN],
    );
    await t.query(
      `INSERT INTO organizations (id, tenant_id, name, domain) VALUES ('org_demo', $1, 'Acme Corp (demo)', $2)`,
      [T, DEMO_DOMAIN],
    );

    const pw = await hashPassword(DEMO_PASSWORD, 1);
    const groups = {
      eng: 'grp_engineering',
      fin: 'grp_finance',
      sre: 'grp_sre',
      con: 'grp_contractors',
      all: 'grp_all_staff',
    };
    for (const [id, name, desc] of [
      [groups.eng, 'Engineering', 'Software engineers'],
      [groups.fin, 'Finance', 'Finance and payroll team'],
      [groups.sre, 'SRE', 'Site reliability / on-call'],
      [groups.con, 'Contractors', 'External contractors (limited access)'],
      [groups.all, 'All Staff', 'Every full-time employee'],
    ] as const)
      await t.query(`INSERT INTO groups (id, tenant_id, name, description) VALUES ($1,$2,$3,$4)`, [id, T, name, desc]);

    const users: { id: string; email: string; name: string; roles: RoleKey[]; groups: string[]; mfa: boolean }[] = [
      {
        id: 'usr_admin',
        email: `admin@${DEMO_DOMAIN}`,
        name: 'Ada Admin',
        roles: ['super_admin'],
        groups: [groups.all],
        mfa: true,
      },
      {
        id: 'usr_alice',
        email: `alice@${DEMO_DOMAIN}`,
        name: 'Alice Engineer',
        roles: [],
        groups: [groups.eng, groups.all],
        mfa: true,
      },
      {
        id: 'usr_bob',
        email: `bob@${DEMO_DOMAIN}`,
        name: 'Bob Finance',
        roles: [],
        groups: [groups.fin, groups.all],
        mfa: false,
      },
      {
        id: 'usr_carol',
        email: `carol@${DEMO_DOMAIN}`,
        name: 'Carol Owner',
        roles: ['app_owner'],
        groups: [groups.eng, groups.sre, groups.all],
        mfa: true,
      },
      {
        id: 'usr_dave',
        email: `dave@${DEMO_DOMAIN}`,
        name: 'Dave Auditor',
        roles: ['auditor'],
        groups: [groups.all],
        mfa: true,
      },
      {
        id: 'usr_erin',
        email: `erin@${DEMO_DOMAIN}`,
        name: 'Erin Contractor',
        roles: [],
        groups: [groups.con],
        mfa: true,
      },
    ];
    for (const u of users) {
      await t.query(
        `INSERT INTO users (id, tenant_id, organization_id, email, display_name, status, password_hash, mfa_secret_enc, mfa_enrolled, last_login_at, created_at)
                      VALUES ($1,$2,'org_demo',$3,$4,'active',$5,$6,$7, now() - interval '2 hours', now() - interval '30 days')`, // accounts older than their last sign-in
        [u.id, T, u.email, u.name, pw, u.mfa ? await keys.encrypt(T, 'user.mfa_secret', newTotpSecret()) : null, u.mfa],
      );
      for (const r of new Set<RoleKey>(['user', ...u.roles]))
        await t.query(
          `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,'seed')`,
          [T, u.id, r],
        );
      for (const g of u.groups)
        await t.query(`INSERT INTO group_memberships (tenant_id, group_id, user_id) VALUES ($1,$2,$3)`, [T, g, u.id]);
    }

    // Devices: one healthy managed laptop, one with disk encryption off, one unmanaged personal device.
    const devices = [
      {
        id: 'dev_alice_mbp',
        user: 'usr_alice',
        name: "Alice's MacBook Pro",
        own: 'corporate',
        managed: true,
        os: 'macos',
        ver: '26.1',
        disk: true,
        edr: true,
      },
      {
        id: 'dev_carol_mbp',
        user: 'usr_carol',
        name: "Carol's MacBook Air",
        own: 'corporate',
        managed: true,
        os: 'macos',
        ver: '26.6',
        disk: true,
        edr: true,
      },
      {
        id: 'dev_bob_win',
        user: 'usr_bob',
        name: "Bob's ThinkPad",
        own: 'corporate',
        managed: true,
        os: 'windows',
        ver: '10.0.22631',
        disk: false,
        edr: true,
      },
      {
        id: 'dev_erin_pc',
        user: 'usr_erin',
        name: "Erin's personal laptop",
        own: 'personal',
        managed: false,
        os: 'windows',
        ver: '10.0.22631',
        disk: true,
        edr: false,
      },
      {
        id: 'dev_admin_mbp',
        user: 'usr_admin',
        name: "Ada's MacBook Pro",
        own: 'corporate',
        managed: true,
        os: 'macos',
        ver: '26.1',
        disk: true,
        edr: true,
      },
    ];
    for (const d of devices) {
      const res = evaluatePosture(
        {
          id: d.id,
          managed: d.managed,
          osType: d.os as 'macos',
          osVersion: d.ver,
          diskEncrypted: d.disk,
          edrRunning: d.edr,
          lastCheckinAt: new Date().toISOString(),
        },
        DEFAULT_POSTURE_PROFILE,
      );
      await t.query(
        `INSERT INTO devices (id, tenant_id, user_id, name, ownership, managed, os_type, os_version, disk_encrypted, edr_running, posture_status, failed_checks, cert_fingerprint, last_checkin_at)
                      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13, now() - interval '5 minutes')`,
        [
          d.id,
          T,
          d.user,
          d.name,
          d.own,
          d.managed,
          d.os,
          d.ver,
          d.disk,
          d.edr,
          res.status,
          JSON.stringify(res.failed),
          null,
        ],
      );
      await t.query(
        `INSERT INTO device_posture_checks (id, tenant_id, device_id, status, checks) VALUES ($1,$2,$3,$4,$5)`,
        [`pchk_${d.id}`, T, d.id, res.status, JSON.stringify(res.checks)],
      );
      await audit.record({
        ...sys,
        actor: { type: 'user', id: d.user, label: users.find((u) => u.id === d.user)?.email },
        action: 'device.registered',
        result: 'success',
        target: { type: 'device', id: d.id, label: d.name },
        deviceId: d.id,
        details: { posture: res.status },
      });
    }

    // Connector group with a fresh, random enrollment token for the local connector simulator.
    const enroll = newToken('dnbenroll');
    await t.query(
      `INSERT INTO connector_groups (id, tenant_id, name, description, location, enroll_token_hash, enroll_token_expires_at, enroll_token_uses_left) VALUES ('cg_hq', $1, 'HQ Datacenter', 'Primary on-prem datacenter', 'Frankfurt, DE', $2, now() + interval '7 days', 3)`,
      [T, sha256(enroll)],
    );
    await t.query(
      `INSERT INTO connector_groups (id, tenant_id, name, description, location) VALUES ('cg_aws', $1, 'AWS eu-west-1', 'Production VPC (deploy a connector to bring it online)', 'Ireland')`,
      [T],
    );

    const apps = [
      {
        id: 'app_wiki',
        name: 'Team Wiki',
        desc: 'Internal knowledge base and runbooks',
        type: 'web',
        host: '127.0.0.1',
        port: 9101,
        alias: 'wiki',
        sens: 'low',
        owner: 'usr_carol',
        cg: 'cg_hq',
        icon: '📚',
        status: 'published',
      },
      {
        id: 'app_gitlab',
        name: 'GitLab',
        desc: 'Source code and CI/CD',
        type: 'web',
        host: '127.0.0.1',
        port: 9102,
        alias: 'gitlab',
        sens: 'high',
        owner: 'usr_carol',
        cg: 'cg_hq',
        icon: '🦊',
        status: 'published',
      },
      {
        id: 'app_grafana',
        name: 'Grafana',
        desc: 'Metrics dashboards',
        type: 'web',
        host: '127.0.0.1',
        port: 9103,
        alias: 'grafana',
        sens: 'medium',
        owner: 'usr_carol',
        cg: 'cg_hq',
        icon: '📈',
        status: 'published',
      },
      {
        id: 'app_payroll',
        name: 'Payroll',
        desc: 'Payroll and compensation (critical)',
        type: 'web',
        host: '127.0.0.1',
        port: 9104,
        alias: 'payroll',
        sens: 'critical',
        owner: 'usr_admin',
        cg: 'cg_hq',
        icon: '💶',
        status: 'published',
      },
      {
        id: 'app_pgprod',
        name: 'Prod Postgres',
        desc: 'Primary production database',
        type: 'database',
        host: 'db.prod.internal',
        port: 5432,
        alias: 'pg-prod',
        sens: 'critical',
        owner: 'usr_carol',
        cg: 'cg_aws',
        icon: '🐘',
        status: 'published',
      },
      {
        id: 'app_bastion',
        name: 'SSH Bastion',
        desc: 'Jump host for production servers',
        type: 'ssh',
        host: 'bastion.corp.internal',
        port: 22,
        alias: 'bastion',
        sens: 'high',
        owner: 'usr_carol',
        cg: 'cg_hq',
        icon: '🖥️',
        status: 'published',
      },
      {
        id: 'app_echo',
        name: 'Lab echo service',
        desc: 'Demo TCP service: try `dnb connect` (native TCP tunnelling)',
        type: 'tcp',
        host: '127.0.0.1',
        port: 9122,
        alias: 'echo',
        sens: 'low',
        owner: 'usr_carol',
        cg: 'cg_hq',
        icon: '🧪',
        status: 'published',
      },
      {
        id: 'app_k8s',
        name: 'Kubernetes API',
        desc: 'Staging cluster API server',
        type: 'kubernetes',
        host: 'k8s-api.staging.internal',
        port: 6443,
        alias: 'k8s-staging',
        sens: 'high',
        owner: 'usr_carol',
        cg: 'cg_aws',
        icon: '☸️',
        status: 'draft',
      },
    ];
    for (const a of apps) {
      await t.query(
        `INSERT INTO applications (id, tenant_id, name, description, app_type, owner_user_id, environment, protocol, internal_host, internal_port, public_alias, sensitivity, connector_group_id, status, icon, signing_secret_enc)
                      VALUES ($1,$2,$3,$4,$5,$6,'production',$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
        [
          a.id,
          T,
          a.name,
          a.desc,
          a.type,
          a.owner,
          a.type === 'web'
            ? 'http'
            : a.type === 'database'
              ? 'postgres'
              : a.type === 'ssh'
                ? 'ssh'
                : a.type === 'tcp'
                  ? 'tcp'
                  : 'https',
          a.host,
          a.port,
          a.alias,
          a.sens,
          a.cg,
          a.status,
          a.icon,
          await keys.encrypt(T, 'app.signing_secret', randomBytes(32).toString('base64url')),
        ],
      );
      await audit.record({
        ...sys,
        actor: { type: 'user', id: a.owner, label: users.find((u) => u.id === a.owner)?.email },
        action: 'app.created',
        result: 'success',
        target: { type: 'application', id: a.id, label: a.name },
      });
    }

    const policies = [
      {
        id: 'pol_eng_code',
        name: 'Engineering → source code & dashboards',
        effect: 'allow',
        prio: 100,
        subjects: { groups: [groups.eng] },
        apps: ['app_gitlab', 'app_grafana'],
        cond: { minAuthStrength: 'mfa', device: 'healthy', requireManagedDevice: true, maxRiskScore: 60 },
        desc: 'Allow Engineering to access GitLab and Grafana from managed healthy devices with MFA.',
      },
      {
        id: 'pol_wiki',
        name: 'Staff & contractors → Team Wiki',
        effect: 'allow',
        prio: 120,
        subjects: { groups: [groups.all, groups.con] },
        apps: ['app_wiki'],
        cond: { minAuthStrength: 'mfa', device: 'healthy', allowUnmanagedViaIsolation: true },
        desc: 'Everyone can read the wiki; unmanaged or unhealthy devices get an isolated browser session.',
      },
      {
        id: 'pol_payroll',
        name: 'Finance → Payroll',
        effect: 'allow',
        prio: 50,
        subjects: { groups: [groups.fin] },
        apps: ['app_payroll'],
        cond: {
          minAuthStrength: 'phishing_resistant',
          device: 'healthy',
          requireManagedDevice: true,
          maxRiskScore: 40,
          timeWindow: { days: [1, 2, 3, 4, 5], startHour: 6, endHour: 22, timezone: 'Europe/Berlin' },
        },
        desc: 'Payroll requires a security key, a healthy managed device and business hours.',
      },
      {
        id: 'pol_sre_prod',
        name: 'SRE → production infrastructure',
        effect: 'allow',
        prio: 50,
        subjects: { groups: [groups.sre] },
        apps: ['app_pgprod', 'app_bastion', 'app_k8s'],
        cond: {
          minAuthStrength: 'phishing_resistant',
          device: 'healthy',
          requireManagedDevice: true,
          maxRiskScore: 40,
          maxSessionAgeMinutes: 240,
        },
        desc: 'Privileged access template.',
      },
      {
        id: 'pol_echo',
        name: 'All staff → Lab echo service',
        effect: 'allow',
        prio: 130,
        subjects: { groups: [groups.all, groups.con] },
        apps: ['app_echo'],
        cond: { minAuthStrength: 'mfa', device: 'registered' },
        desc: 'Lets everyone try native TCP tunnelling with the dnb client.',
      },
      {
        id: 'pol_geo',
        name: 'Block embargoed locations',
        effect: 'deny',
        prio: 10,
        subjects: { everyone: true },
        all: true,
        cond: { blockedCountries: ['KP', 'IR', 'SY', 'CU'] },
        desc: 'Tenant-wide guardrail.',
      },
      {
        id: 'pol_mon_gitlab',
        name: 'Pilot: security keys for GitLab',
        effect: 'allow',
        prio: 90,
        mode: 'monitor',
        subjects: { groups: [groups.eng] },
        apps: ['app_gitlab'],
        cond: { minAuthStrength: 'phishing_resistant', device: 'healthy' },
        desc: 'Monitor-only pilot: shows who would be challenged if GitLab required security keys.',
      },
    ] as const;
    for (const p of policies) {
      await t.query(
        `INSERT INTO policies (id, tenant_id, name, description, enabled, mode, effect, priority, subjects, conditions, obligations, created_by) VALUES ($1,$2,$3,$4,true,$5,$6,$7,$8,$9,'{}','usr_admin')`,
        [
          p.id,
          T,
          p.name,
          p.desc,
          'mode' in p ? p.mode : 'enforce',
          p.effect,
          p.prio,
          JSON.stringify(p.subjects),
          JSON.stringify(p.cond),
        ],
      );
      if ('all' in p)
        await t.query(
          `INSERT INTO policy_bindings (tenant_id, policy_id, target_kind, target_value) VALUES ($1,$2,'all','*')`,
          [T, p.id],
        );
      for (const a of 'apps' in p ? p.apps : [])
        await t.query(
          `INSERT INTO policy_bindings (tenant_id, policy_id, target_kind, target_value) VALUES ($1,$2,'application',$3)`,
          [T, p.id, a],
        );
      await audit.record({
        ...sys,
        actor: { type: 'user', id: 'usr_admin', label: `admin@${DEMO_DOMAIN}` },
        action: 'policy.created',
        result: 'success',
        target: { type: 'policy', id: p.id, label: p.name },
      });
    }

    await t.query(
      `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source) VALUES ('risk_demo_erin', $1, 'usr_erin', 'impossible_travel', 'low', 'Sign-ins from Lisbon and Toronto 40 minutes apart (demo signal).', 'demo')`,
      [T],
    );
    for (const s of ['organization', 'users'] as const)
      await t.query(
        `INSERT INTO onboarding_steps (tenant_id, step_key, status, completed_by) VALUES ($1,$2,'complete','seed')`,
        [T, s],
      );
    await audit.record({
      ...sys,
      actor: { type: 'user', id: 'usr_admin', label: `admin@${DEMO_DOMAIN}` },
      action: 'auth.login',
      result: 'success',
      target: { type: 'user', id: 'usr_admin', label: `admin@${DEMO_DOMAIN}` },
      details: { method: 'password+totp' },
    });
    return { enroll, users: users.length, apps: apps.length, policies: policies.length, devices: devices.length };
  });
  if (!seeded) return { created: false, summary: {} };
  const { enroll, ...summary } = seeded;
  if (opts.writeFiles !== false && config.env !== 'test') {
    const tokenFile = process.env.DNB_DEMO_TOKEN_FILE ?? '.data/demo-enrollment.token';
    mkdirSync(dirname(tokenFile), { recursive: true });
    writeFileSync(tokenFile, enroll, { mode: 0o600 });
  }
  return { created: true, enrollmentToken: enroll, summary };
}
