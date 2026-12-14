/**
 * The Lucent Shield database: one SQLite file in the data directory (a Bash
 * Cloud disk, or ./data locally), opened with Node's built-in driver.
 *
 * Schema changes are numbered migrations, each run once and recorded in
 * schema_migrations. Key columns (ids, organisation, owner, email, time) are
 * real columns with constraints; the remaining details of a record live in a
 * JSON "doc" column so features can grow without a migration for every field.
 * The SQL is kept portable so the same tables can move to PostgreSQL.
 *
 * On first start after upgrading from the JSON-file store, every JSON file is
 * imported and then moved to data/json-backup-<date>/, never deleted.
 */
import { DatabaseSync } from "node:sqlite";
import { existsSync, mkdirSync, readFileSync, renameSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { randomUUID } from "node:crypto";

export const DATA_DIR = resolve(process.env.LUCENT_DATA_DIR ?? "data");
if (!existsSync(DATA_DIR)) mkdirSync(DATA_DIR, { recursive: true });

export const db = new DatabaseSync(join(DATA_DIR, "lucent.db"));
db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");

const ROLES = "'owner','admin','security','auditor','viewer'";

/** Numbered migrations. Never edit one that has shipped: add a new one. */
const MIGRATIONS: string[] = [
  // 1: the core model.
  `CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
   CREATE TABLE users (
     id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, doc TEXT NOT NULL
   );
   CREATE TABLE orgs (
     id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('personal','team')),
     created_by TEXT REFERENCES users(id) ON DELETE SET NULL, created_at TEXT NOT NULL, doc TEXT NOT NULL
   );
   CREATE TABLE memberships (
     org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     role TEXT NOT NULL CHECK (role IN (${ROLES})), created_at TEXT NOT NULL,
     PRIMARY KEY (org_id, user_id)
   );
   CREATE INDEX memberships_user ON memberships(user_id);
   CREATE TABLE invites (
     id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE, email TEXT NOT NULL,
     role TEXT NOT NULL CHECK (role IN (${ROLES})), invited_by TEXT, created_at TEXT NOT NULL,
     UNIQUE (org_id, email)
   );
   CREATE TABLE assets (
     id TEXT PRIMARY KEY, org_id TEXT REFERENCES orgs(id) ON DELETE CASCADE, owner_id TEXT,
     created_at TEXT NOT NULL, doc TEXT NOT NULL
   );
   CREATE INDEX assets_org ON assets(org_id);
   CREATE TABLE alerts (
     id TEXT PRIMARY KEY, org_id TEXT REFERENCES orgs(id) ON DELETE CASCADE, asset_id TEXT,
     at TEXT NOT NULL, read INTEGER NOT NULL DEFAULT 0, doc TEXT NOT NULL
   );
   CREATE INDEX alerts_org ON alerts(org_id, at);
   CREATE TABLE events (
     id TEXT PRIMARY KEY, org_id TEXT REFERENCES orgs(id) ON DELETE CASCADE, at TEXT NOT NULL, doc TEXT NOT NULL
   );
   CREATE INDEX events_org ON events(org_id, at);
   CREATE TABLE authorizations (
     id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, org_id TEXT, asset_id TEXT, doc TEXT NOT NULL
   );
   CREATE TABLE logins (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, doc TEXT NOT NULL);`,

  // 2: the Trust Ledger. Append-only: the database itself refuses updates and deletes.
  `CREATE TABLE ledger (
     seq INTEGER PRIMARY KEY, at TEXT NOT NULL, org_id TEXT, actor_id TEXT, actor_email TEXT,
     action TEXT NOT NULL, target TEXT, detail TEXT NOT NULL, ip TEXT,
     prev_hash TEXT NOT NULL, hash TEXT NOT NULL UNIQUE
   );
   CREATE INDEX ledger_org ON ledger(org_id, seq);
   CREATE TRIGGER ledger_no_update BEFORE UPDATE ON ledger BEGIN SELECT RAISE(ABORT, 'the ledger is append-only'); END;
   CREATE TRIGGER ledger_no_delete BEFORE DELETE ON ledger BEGIN SELECT RAISE(ABORT, 'the ledger is append-only'); END;
   CREATE TABLE ledger_checkpoints (seq INTEGER PRIMARY KEY, at TEXT NOT NULL, hash TEXT NOT NULL, signature TEXT NOT NULL);
   CREATE TRIGGER checkpoints_no_update BEFORE UPDATE ON ledger_checkpoints BEGIN SELECT RAISE(ABORT, 'checkpoints are append-only'); END;
   CREATE TRIGGER checkpoints_no_delete BEFORE DELETE ON ledger_checkpoints BEGIN SELECT RAISE(ABORT, 'checkpoints are append-only'); END;`,

  // 3: trials (one per person, whatever happens to their accounts) and Bash Cloud.
  `CREATE TABLE trial_grants (identity TEXT PRIMARY KEY, kind TEXT NOT NULL, org_id TEXT, granted_at TEXT NOT NULL);
   CREATE TABLE identities (
     provider TEXT NOT NULL, subject TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     linked_at TEXT NOT NULL, PRIMARY KEY (provider, subject)
   );
   CREATE TABLE integration_events (
     id TEXT PRIMARY KEY, provider TEXT NOT NULL, type TEXT NOT NULL, subject TEXT, received_at TEXT NOT NULL,
     status TEXT NOT NULL CHECK (status IN ('done','pending','ignored')), doc TEXT NOT NULL
   );
   CREATE INDEX integration_pending ON integration_events(provider, subject, status);
   CREATE TABLE hosted_apps (
     provider TEXT NOT NULL, external_id TEXT NOT NULL, org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     asset_id TEXT NOT NULL UNIQUE REFERENCES assets(id) ON DELETE CASCADE, doc TEXT NOT NULL,
     PRIMARY KEY (provider, external_id, org_id)
   );`,

  // 4: findings as records with a life: status, owner, history.
  `CREATE TABLE findings (
     id TEXT PRIMARY KEY,
     org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
     fingerprint TEXT NOT NULL,
     rule TEXT NOT NULL,
     severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low')),
     status TEXT NOT NULL CHECK (status IN ('open','in_progress','accepted','fixed')),
     assignee_id TEXT REFERENCES users(id) ON DELETE SET NULL,
     first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, fixed_at TEXT,
     doc TEXT NOT NULL,
     UNIQUE (asset_id, fingerprint)
   );
   CREATE INDEX findings_org ON findings(org_id, status, severity);
   CREATE TABLE finding_events (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
     at TEXT NOT NULL, actor_id TEXT, actor_email TEXT, kind TEXT NOT NULL, text TEXT NOT NULL
   );
   CREATE INDEX finding_events_f ON finding_events(finding_id, id);`,

  // 5: Detective: raw signals, and the incidents they are grouped into.
  `CREATE TABLE signals (
     id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     asset_id TEXT REFERENCES assets(id) ON DELETE CASCADE, at TEXT NOT NULL,
     source TEXT NOT NULL, type TEXT NOT NULL, incident_id TEXT, doc TEXT NOT NULL
   );
   CREATE INDEX signals_asset ON signals(asset_id, at);
   CREATE INDEX signals_org ON signals(org_id, at);
   CREATE TABLE incidents (
     id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
     rule TEXT NOT NULL,
     classification TEXT NOT NULL CHECK (classification IN ('normal_load','application_defect','configuration_mistake','infrastructure_failure','suspicious_activity','confirmed_incident','inconclusive')),
     severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low')),
     status TEXT NOT NULL CHECK (status IN ('open','investigating','resolved')),
     opened_at TEXT NOT NULL, updated_at TEXT NOT NULL, resolved_at TEXT, doc TEXT NOT NULL
   );
   CREATE INDEX incidents_org ON incidents(org_id, status, opened_at);
   CREATE TABLE incident_events (
     id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
     at TEXT NOT NULL, actor_email TEXT, kind TEXT NOT NULL, text TEXT NOT NULL
   );`,

  // 6: Self-Healer: proposed, approved and executed repairs, each with its full record.
  `CREATE TABLE remediations (
     id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL, incident_id TEXT,
     action TEXT NOT NULL,
     risk TEXT NOT NULL CHECK (risk IN ('low','medium','high','critical')),
     status TEXT NOT NULL CHECK (status IN ('proposed','approved','rejected','cancelled','executing','succeeded','failed','blocked')),
     idempotency_key TEXT NOT NULL UNIQUE,
     created_at TEXT NOT NULL, updated_at TEXT NOT NULL, doc TEXT NOT NULL
   );
   CREATE INDEX remediations_org ON remediations(org_id, status, created_at);
   CREATE INDEX remediations_asset ON remediations(asset_id, status);
   CREATE TABLE remediation_events (
     id INTEGER PRIMARY KEY AUTOINCREMENT, remediation_id TEXT NOT NULL REFERENCES remediations(id) ON DELETE CASCADE,
     at TEXT NOT NULL, actor_email TEXT, kind TEXT NOT NULL, text TEXT NOT NULL
   );`,

  // 7: Compliance: people's attestations and "not applicable" decisions, and snapshots over time.
  `CREATE TABLE compliance_statements (
     id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     control_id TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('attestation','not_applicable')),
     statement TEXT NOT NULL, by_id TEXT, by_email TEXT NOT NULL, at TEXT NOT NULL, expires_at TEXT, withdrawn_at TEXT
   );
   CREATE INDEX compliance_statements_org ON compliance_statements(org_id, control_id);
   CREATE TABLE compliance_snapshots (
     id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     at TEXT NOT NULL, framework TEXT NOT NULL, summary TEXT NOT NULL
   );
   CREATE INDEX compliance_snapshots_org ON compliance_snapshots(org_id, framework, at);`,

  // 8: departments inside an organisation, their members and leads; members
  // limited to their departments; invitations into a department.
  `CREATE TABLE departments (
     id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     parent_id TEXT REFERENCES departments(id) ON DELETE RESTRICT,
     name TEXT NOT NULL, created_at TEXT NOT NULL
   );
   CREATE INDEX departments_org ON departments(org_id, parent_id);
   CREATE TABLE department_members (
     department_id TEXT NOT NULL REFERENCES departments(id) ON DELETE CASCADE,
     org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     lead INTEGER NOT NULL DEFAULT 0, added_at TEXT NOT NULL,
     PRIMARY KEY (department_id, user_id)
   );
   CREATE INDEX department_members_user ON department_members(org_id, user_id);
   ALTER TABLE memberships ADD COLUMN scoped INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE invites ADD COLUMN department_id TEXT;`,

  // 9: cloud access keys (encrypted) and server agents' tokens (hashed).
  `CREATE TABLE asset_secrets (
     asset_id TEXT PRIMARY KEY REFERENCES assets(id) ON DELETE CASCADE,
     org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     kind TEXT NOT NULL, value TEXT NOT NULL, created_at TEXT NOT NULL
   );
   CREATE TABLE agent_tokens (
     token_hash TEXT PRIMARY KEY,
     asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
     org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     created_at TEXT NOT NULL, last_used_at TEXT
   );
   CREATE INDEX agent_tokens_asset ON agent_tokens(asset_id);`,

  // 10: keys for the application SDKs (hashed), one per app.
  `CREATE TABLE app_keys (
     key_hash TEXT PRIMARY KEY,
     asset_id TEXT NOT NULL UNIQUE REFERENCES assets(id) ON DELETE CASCADE,
     org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     created_at TEXT NOT NULL, last_used_at TEXT
   );`,

  // 11: online payments through Paystack. A plan is switched on only once
  // Paystack confirms the payment, and each payment is applied once.
  `CREATE TABLE payments (
     reference TEXT PRIMARY KEY,
     org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
     user_id TEXT, email TEXT NOT NULL,
     edition TEXT NOT NULL, cycle TEXT NOT NULL CHECK (cycle IN ('monthly','annual')), periods INTEGER NOT NULL,
     currency TEXT NOT NULL CHECK (currency IN ('NGN','USD')), amount INTEGER NOT NULL,
     status TEXT NOT NULL CHECK (status IN ('pending','success','failed','mismatch')),
     created_at TEXT NOT NULL, paid_at TEXT, channel TEXT, applied INTEGER NOT NULL DEFAULT 0, plan_until TEXT
   );
   CREATE INDEX payments_org ON payments(org_id, created_at);`,

  // 12: Lucent Shield Guard, for apps hosted anywhere: attacks counted per visitor fingerprint
  // (browser, session, phone on its network; never a bare address) and who is locked out.
  `CREATE TABLE guard_strikes (
     asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
     id TEXT NOT NULL, at INTEGER NOT NULL
   );
   CREATE INDEX guard_strikes_id ON guard_strikes(asset_id, id, at);
   CREATE TABLE guard_bans (
     asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
     id TEXT NOT NULL, until INTEGER, at INTEGER NOT NULL,
     PRIMARY KEY (asset_id, id)
   );
   CREATE TABLE guard_events (
     asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
     at TEXT NOT NULL, kind TEXT NOT NULL, rule TEXT NOT NULL, path TEXT NOT NULL, method TEXT NOT NULL, ip TEXT NOT NULL, strike INTEGER NOT NULL, locked INTEGER NOT NULL
   );
   CREATE INDEX guard_events_asset ON guard_events(asset_id, at);`,

  // 13: the shared watchlist: someone locked out of one app protected by the Guard is watched on
  // every other one for a week (a one-way fingerprint of the phone on its network).
  `CREATE TABLE guard_watch (watch TEXT PRIMARY KEY, until INTEGER NOT NULL);`,

  // 14: why a Guard ban exists: an attacker locked out, or a signed-in session ended because it
  // was used from a second device (stolen), which only needs the person to sign in again.
  `ALTER TABLE guard_bans ADD COLUMN reason TEXT NOT NULL DEFAULT 'attack';`,
];

function migrate(): void {
  db.exec("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)");
  const done = new Set((db.prepare("SELECT version FROM schema_migrations").all() as { version: number }[]).map((r) => r.version));
  MIGRATIONS.forEach((sql, i) => {
    const version = i + 1;
    if (done.has(version)) return;
    tx(() => {
      db.exec(sql);
      db.prepare("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)").run(version, new Date().toISOString());
    });
  });
}

/** Runs fn in one transaction: all of it happens, or none of it. */
export function tx<T>(fn: () => T): T {
  db.exec("BEGIN IMMEDIATE");
  try {
    const out = fn();
    db.exec("COMMIT");
    return out;
  } catch (err) {
    db.exec("ROLLBACK");
    throw err;
  }
}

export const getMeta = (key: string): string | undefined => (db.prepare("SELECT value FROM meta WHERE key = ?").get(key) as { value: string } | undefined)?.value;
export const setMeta = (key: string, value: string): void => { db.prepare("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(key, value); };

/** Rows with a JSON doc come back as their doc. */
export const parse = <T>(row: { doc: string } | undefined): T | undefined => (row ? (JSON.parse(row.doc) as T) : undefined);
export const parseAll = <T>(rows: unknown[]): T[] => (rows as { doc: string }[]).map((r) => JSON.parse(r.doc) as T);

const JSON_FILES = ["users.json", "assets.json", "alerts.json", "events.json", "authorizations.json", "logins.json", "meta.json"];

function readOld<T>(name: string, fallback: T): T {
  const p = join(DATA_DIR, name);
  if (!existsSync(p)) return fallback;
  try { return JSON.parse(readFileSync(p, "utf8")) as T; } catch { return fallback; }
}

/**
 * Imports the JSON-file store (versions before 0.20) into the database, once.
 * Every person gets a personal organisation that owns their assets, alerts and
 * activity. Returns what was imported, for the ledger's first entry.
 */
function importJson(): Record<string, number> | null {
  if (getMeta("json_imported")) return null;
  const present = JSON_FILES.filter((f) => existsSync(join(DATA_DIR, f)));
  if (!present.length) { setMeta("json_imported", new Date().toISOString()); return null; }
  const users = readOld<any[]>("users.json", []);
  const assets = readOld<any[]>("assets.json", []);
  const alerts = readOld<any[]>("alerts.json", []);
  const events = readOld<any[]>("events.json", []);
  const auths = readOld<any[]>("authorizations.json", []);
  const logins = readOld<any[]>("logins.json", []);
  const meta = readOld<{ scans?: number }>("meta.json", {});
  const orgOf = new Map<string, string>();
  const now = new Date().toISOString();
  tx(() => {
    for (const u of users) {
      const { plan, bashCloud, usage, freeMonitorAt, ...doc } = u;
      db.prepare("INSERT INTO users (id, email, created_at, doc) VALUES (?, ?, ?, ?)").run(u.id, u.email, u.createdAt, JSON.stringify(doc));
      const orgId = randomUUID();
      orgOf.set(u.id, orgId);
      // A paid plan carries over under its new edition name.
      const edition = plan ? ({ solo: "starter", team: "professional", business: "business" } as Record<string, string>)[plan.code] : undefined;
      const orgDoc = { plan: edition ? { edition, cycle: "monthly", paidUntil: plan.paidUntil } : undefined, bashCloud };
      db.prepare("INSERT INTO orgs (id, name, kind, created_by, created_at, doc) VALUES (?, ?, 'personal', ?, ?, ?)").run(orgId, `${u.name || u.email}'s workspace`, u.id, u.createdAt, JSON.stringify(orgDoc));
      db.prepare("INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)").run(orgId, u.id, now);
    }
    for (const a of assets) {
      const orgId = a.ownerId ? orgOf.get(a.ownerId) ?? null : null;
      db.prepare("INSERT INTO assets (id, org_id, owner_id, created_at, doc) VALUES (?, ?, ?, ?, ?)").run(a.id, orgId, a.ownerId ?? null, a.createdAt, JSON.stringify({ ...a, orgId }));
    }
    for (const a of alerts) {
      const orgId = a.ownerId ? orgOf.get(a.ownerId) ?? null : null;
      db.prepare("INSERT INTO alerts (id, org_id, asset_id, at, read, doc) VALUES (?, ?, ?, ?, ?, ?)").run(a.id, orgId, a.assetId, a.at, a.read ? 1 : 0, JSON.stringify({ ...a, orgId }));
    }
    for (const e of events) {
      const orgId = orgOf.get(e.ownerId) ?? null;
      if (!orgId) continue;
      db.prepare("INSERT INTO events (id, org_id, at, doc) VALUES (?, ?, ?, ?)").run(e.id, orgId, e.at, JSON.stringify({ ...e, orgId }));
    }
    for (const a of [...auths].reverse()) {
      db.prepare("INSERT INTO authorizations (at, org_id, asset_id, doc) VALUES (?, ?, ?, ?)").run(a.at, a.userId ? orgOf.get(a.userId) ?? null : null, a.assetId ?? null, JSON.stringify(a));
    }
    for (const l of [...logins].reverse()) db.prepare("INSERT INTO logins (at, doc) VALUES (?, ?)").run(l.at, JSON.stringify(l));
    setMeta("scans", String(meta.scans ?? 0));
    setMeta("json_imported", now);
  });
  // Keep the old files, out of the way.
  const backup = join(DATA_DIR, `json-backup-${now.slice(0, 10)}`);
  mkdirSync(backup, { recursive: true });
  for (const f of present) { try { renameSync(join(DATA_DIR, f), join(backup, f)); } catch { /* left in place */ } }
  return { users: users.length, assets: assets.length, alerts: alerts.length, events: events.length, authorizations: auths.length, logins: logins.length };
}

migrate();
/** Set when this start imported the old JSON files (the ledger records it). */
export const IMPORTED = importJson();

/** True if anything is left over from the JSON store (for the admin to see). */
export const jsonBackups = (): string[] => readdirSync(DATA_DIR).filter((f) => f.startsWith("json-backup-"));
