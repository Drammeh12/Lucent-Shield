// Persistence for Lucent Shield, on the SQLite database in db.ts: people,
// organisations and their members, the assets each organisation protects with
// their last scan, alerts, activity, the authorization trail, sign-ins, trials
// and links to Bash Cloud. Every query that reads an organisation's data takes
// the organisation's id, so one organisation can never read another's.

import { randomUUID, randomBytes, scryptSync, timingSafeEqual, createHash } from "node:crypto";
import { ARGON2_AVAILABLE, argonHash, argonCheck, argonUpgradeDue } from "./argon.ts";
import { countBySeverity, type Finding, type ScanResult } from "../types.ts";
import { shieldFor, type AssetKind, type Shield } from "../engine.ts";
import { db, tx, getMeta, setMeta, parse, parseAll } from "./db.ts";
import { syncScan } from "./findings.ts";
import { signal } from "./detective.ts";

export type Role = "owner" | "admin" | "security" | "auditor" | "viewer";
export const ROLES: Role[] = ["owner", "admin", "security", "auditor", "viewer"];

export interface User {
  id: string;
  email: string;
  name: string;
  /** scrypt hash of the password, with its own random salt. Never the password.
   *  Empty for accounts that only sign in through Bash Cloud. */
  salt: string;
  hash: string;
  /** Argon2id hash ("argon2id$v=19$..."), replacing salt/hash. */
  pw?: string;
  createdAt: string;
  lastLoginAt: string | null;
  /** Scans this person has run. */
  scans: number;
  /** Two-step login: the authenticator secret, the last code step used (no code
   *  works twice), and hashes of the unused recovery codes. */
  totp?: { secret: string; lastStep: number; recovery: string[]; enabledAt: string };
  /** A secret being set up, not active until a code from it is confirmed. */
  totpPending?: { secret: string; at: string };
  /** Signs in through Bash Cloud only (no Lucent Shield password). */
  passwordless?: boolean;
  /** Switched off by the platform admin (after a report, for example): cannot sign in, and its
   *  monitoring pauses. Nothing is deleted; the admin can switch it back on. */
  disabled?: { at: string; by: string; reason: string };
}

/** What is safe to send to a browser about a user. */
export type PublicUser = Omit<User, "salt" | "hash" | "pw" | "totp" | "totpPending"> & { twoStep: boolean; recoveryLeft: number };
export const publicUser = ({ salt, hash, pw, totp, totpPending, ...u }: User): PublicUser => ({ ...u, twoStep: !!totp, recoveryLeft: totp?.recovery.length ?? 0 });

export type Edition = "starter" | "professional" | "business" | "enterprise" | "sovereign" | "mssp";

export interface Org {
  id: string;
  name: string;
  /** personal: one per person, created with the account. team: created to work together. */
  kind: "personal" | "team";
  createdBy: string | null;
  createdAt: string;
  /** A paid edition and the day it runs until (set after payment). */
  plan?: { edition: Edition; cycle: "monthly" | "annual"; paidUntil: string; amount?: { ngn: number; usd: number } };
  /** The organisation's free trial. */
  trial?: { kind: "external" | "bashcloud"; startedAt: string; endsAt: string };
  /** Proven to host on Bash Cloud (for its pricing). */
  bashCloud?: { since: string; host: string };
  /** Scans run in the current period. */
  usage?: { period: string; scans: number };
  /** Organisation security policy. Two-step login is required everywhere already. */
  /** The code this organisation's AWS roles require from Lucent Shield (AWS "external ID"). Never chosen by a customer. */
  awsExternalId?: string;
  policy?: { retentionDays?: number; automation?: { enabled: boolean; autoLow: boolean; autoMedium: boolean; criticalAssets: string[] } };
}

/** A problem live monitoring saw. node: where it shows on the map. */
export interface LiveIssue { id: string; node: "code" | "api" | "db" | "server"; level: "red" | "amber"; title: string; detail: string; where?: string; fix: string; since: string; source: "live" | "bashcloud"; until?: string; kind?: string; count?: number }

export interface Asset {
  id: string;
  /** The organisation this asset belongs to. Only its members can see it. */
  orgId: string | null;
  /** Who added it. */
  ownerId?: string;
  name: string;
  kind: AssetKind;
  target: string;
  /** The operator confirmed they own or are authorised to test this. */
  authorized: boolean;
  /** Web assets must prove domain ownership before they can be scanned. */
  verified: boolean;
  /** How ownership was proven: dns, file, team, or bashcloud (vouched for by a signed Bash Cloud event). */
  verifiedBy?: string;
  /** The token the operator publishes (DNS or file) to prove domain ownership. */
  verifyToken: string;
  /** For owners who cannot change files or DNS: a request for a person to confirm ownership. */
  verifyRequest?: { note: string; contact: string; at: string; status: "pending" | "approved" | "declined"; reason?: string; reviewedBy?: string; reviewedAt?: string };
  /** Monitored: re-scanned automatically on a schedule. */
  monitor: boolean;
  /** The department it belongs to, if any. Members limited to departments see only their departments' assets. */
  departmentId?: string | null;
  /** A cloud account (kind "cloud"): which one, never the key. The key is encrypted in asset_secrets. */
  cloud?: { provider: "aws" | "azure" | "gcp"; method?: "key" | "role" | "federated"; fed?: { tenantId?: string; clientId?: string; provider?: string; serviceAccount?: string }; roleArn?: string; accountId: string; arn: string; keyHint: string; regions: string[]; connectedAt: string; inventory?: { regions: string[]; users: number; buckets: number; securityGroups: number; trails: number } };
  /** A server with the agent (kind "host"): what its last report said. */
  host?: { platform?: "docker" | "kubernetes"; hostname: string; os: string; kernel: string; docker: string; rootless: boolean; agentVersion: string; lastReportAt: string | null; silentSince?: string | null; images: number; containers: { name: string; image: string; state: string; ports: string[] }[] };
  createdAt: string;
  lastScanAt: string | null;
  shield: Shield;
  counts: ReturnType<typeof countBySeverity>;
  findings: Finding[];
  /** The site sits behind Lucent Shield on Bash Cloud (seen in its last scan). */
  shielded?: boolean;
  /** How many files the last scan read (repo and forensic scans). */
  filesScanned?: number;
  /** Where it is hosted, when known. */
  provider?: "bashcloud";
  /** For apps hosted on Bash Cloud: the latest deployment it told us about. */
  deployment?: { serviceId: string; slug: string; url: string; domains: string[]; repo?: string; branch?: string; commit?: string; previousCommit?: string; deployedAt?: string; deployments: number };
  /** Live monitoring: problems seen between full scans, each tied to a part of the map. */
  live?: { issues: LiveIssue[]; headers?: string[] };
  /** A first scan is waiting to run in the background. */
  scanQueued?: boolean;
}

export type AlertType = "worsened" | "recovered" | "new-issues" | "incident";

export interface Alert {
  id: string;
  orgId: string | null;
  assetId: string;
  assetName: string;
  type: AlertType;
  message: string;
  at: string;
  read: boolean;
}

export type EventType = "added" | "verified" | "scan" | "autoscan" | "protect-on" | "protect-off" | "removed" | "integration";
export interface ActivityEvent { id: string; orgId: string; assetId: string; assetName: string; type: EventType; text: string; at: string; shield?: string }

const SCRYPT = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
function hashPassword(password: string, salt: string): string {
  return scryptSync(password, Buffer.from(salt, "hex"), 64, SCRYPT).toString("hex");
}
// Used when an email has no account, so a wrong email takes as long as a wrong password.
const DUMMY_SALT = randomBytes(16).toString("hex");

const now = () => new Date().toISOString();
/** A trial is granted once per person, keyed by a hash of their email (never the email itself). */
export const emailIdentity = (email: string) => `email:${createHash("sha256").update(email.trim().toLowerCase()).digest("hex")}`;

// One scan per asset at a time (a button press and the monitor can't collide).
const scanning = new Set<string>();

function saveUser(u: User): void {
  db.prepare("UPDATE users SET email = ?, doc = ? WHERE id = ?").run(u.email, JSON.stringify(u), u.id);
}
function saveOrg(o: Org): void {
  db.prepare("UPDATE orgs SET name = ?, doc = ? WHERE id = ?").run(o.name, JSON.stringify(orgDoc(o)), o.id);
}
const orgDoc = ({ id, name, kind, createdBy, createdAt, ...rest }: Org) => rest;
const rowToOrg = (r: any): Org => ({ id: r.id, name: r.name, kind: r.kind, createdBy: r.created_by, createdAt: r.created_at, ...JSON.parse(r.doc) });
function saveAsset(a: Asset): void {
  db.prepare("UPDATE assets SET org_id = ?, owner_id = ?, doc = ? WHERE id = ?").run(a.orgId, a.ownerId ?? null, JSON.stringify(a), a.id);
}

export const store = {
  /** Claims the asset for scanning; false if it is already being scanned. */
  beginScan(id: string): boolean {
    if (scanning.has(id)) return false;
    scanning.add(id);
    return true;
  },
  endScan(id: string): void {
    scanning.delete(id);
  },
  isScanning(id: string): boolean {
    return scanning.has(id);
  },

  /* ---------- people ---------- */

  userByEmail(email: string): User | undefined {
    return parse<User>(db.prepare("SELECT doc FROM users WHERE email = ?").get(email.trim().toLowerCase()) as any);
  },
  user(id: string): User | undefined {
    return parse<User>(db.prepare("SELECT doc FROM users WHERE id = ?").get(id) as any);
  },
  listUsers(): User[] {
    return parseAll<User>(db.prepare("SELECT doc FROM users ORDER BY created_at DESC").all());
  },
  /** Creates a person and their personal organisation. No password: signs in through Bash Cloud only. */
  createUser(input: { email: string; name: string; password?: string }): { user: User; org: Org } {
    const email = input.email.trim().toLowerCase();
    const salt = input.password ? randomBytes(16).toString("hex") : "";
    const argon = !!input.password && ARGON2_AVAILABLE;
    const user: User = { id: randomUUID(), email, name: input.name.trim().slice(0, 80), salt, hash: input.password && !argon ? hashPassword(input.password, salt) : "", ...(argon ? { pw: argonHash(input.password!) } : {}), createdAt: now(), lastLoginAt: null, scans: 0, ...(input.password ? {} : { passwordless: true }) };
    return tx(() => {
      try { db.prepare("INSERT INTO users (id, email, created_at, doc) VALUES (?, ?, ?, ?)").run(user.id, email, user.createdAt, JSON.stringify(user)); }
      catch { throw new Error("exists"); }
      const org = this.createOrg({ name: `${user.name || email}'s workspace`, kind: "personal", userId: user.id });
      return { user, org };
    });
  },
  /** The account for this email and password, or undefined. Same work either way. */
  checkPassword(email: string, password: string): User | undefined {
    const u = this.userByEmail(email);
    // Argon2id (current), else the older scrypt hash, which is upgraded to Argon2id on a correct sign-in.
    if (u?.pw) return argonCheck(password, u.pw) ? u : undefined;
    const usable = !!u && !!u.hash;
    const got = Buffer.from(hashPassword(password, usable ? u!.salt : DUMMY_SALT), "hex");
    const want = Buffer.from(usable ? u!.hash : "00".repeat(64), "hex");
    const ok = usable && got.length === want.length && timingSafeEqual(got, want);
    if (ok && argonUpgradeDue(`scrypt$${u!.hash}`)) this.updateUser(u!.id, (x) => { x.pw = argonHash(password); x.hash = ""; });
    return ok ? this.user(u!.id) ?? u : undefined;
  },
  /** Applies a change to one account and saves it. */
  updateUser(id: string, change: (u: User) => void): User | undefined {
    const u = this.user(id);
    if (!u) return undefined;
    change(u);
    saveUser(u);
    return u;
  },
  setTotpPending(id: string, secret: string): void {
    this.updateUser(id, (u) => { u.totpPending = { secret, at: now() }; });
  },
  /** The pending secret, if it was started within the last 15 minutes. */
  totpPending(id: string): string | undefined {
    const p = this.user(id)?.totpPending;
    return p && Date.now() - Date.parse(p.at) < 15 * 60_000 ? p.secret : undefined;
  },
  enableTotp(id: string, secret: string, recovery: string[], step: number): void {
    this.updateUser(id, (u) => { u.totp = { secret, lastStep: step, recovery, enabledAt: now() }; delete u.totpPending; });
  },
  setDisabled(id: string, info: { by: string; reason: string } | null): void {
    this.updateUser(id, (u) => { if (info) u.disabled = { at: now(), ...info }; else delete u.disabled; });
  },
  disableTotp(id: string): void {
    this.updateUser(id, (u) => { delete u.totp; delete u.totpPending; });
  },
  /** Records a code step as used; false if it (or a later one) was already used. */
  useTotpStep(id: string, step: number): boolean {
    let ok = false;
    this.updateUser(id, (u) => { if (u.totp && step > u.totp.lastStep) { u.totp.lastStep = step; ok = true; } });
    return ok;
  },
  /** Spends a recovery code; each one works once. */
  useRecoveryCode(id: string, hash: string): boolean {
    let ok = false;
    this.updateUser(id, (u) => {
      const i = u.totp?.recovery.indexOf(hash) ?? -1;
      if (u.totp && i >= 0) { u.totp.recovery.splice(i, 1); ok = true; }
    });
    return ok;
  },
  touchLogin(id: string): void {
    this.updateUser(id, (u) => { u.lastLoginAt = now(); });
  },

  /**
   * Deletes a person. Their personal organisation and everything in it goes
   * too. A team organisation they alone own blocks deletion while it has other
   * members (ownership must be handed over first); with no one else in it, it
   * is deleted as well. The authorization trail and the ledger are kept.
   */
  deleteUser(id: string): { assets: number; blockedBy?: string } {
    const user = this.user(id);
    if (!user) return { assets: 0 };
    const mine = this.orgsFor(id);
    for (const { org, role } of mine) {
      if (org.kind !== "team" || role !== "owner") continue;
      const others = this.members(org.id).filter((m) => m.userId !== id);
      if (others.length && !others.some((m) => m.role === "owner")) return { assets: 0, blockedBy: org.name };
    }
    return tx(() => {
      let assets = 0;
      for (const { org, role } of mine) {
        const sole = this.members(org.id).length === 1;
        if (org.kind === "personal" || (role === "owner" && sole)) {
          assets += (db.prepare("SELECT COUNT(*) AS n FROM assets WHERE org_id = ?").get(org.id) as { n: number }).n;
          db.prepare("DELETE FROM orgs WHERE id = ?").run(org.id);
        }
      }
      db.prepare("DELETE FROM users WHERE id = ?").run(id);
      return { assets };
    });
  },

  /* ---------- organisations ---------- */

  createOrg(input: { name: string; kind: "personal" | "team"; userId: string }): Org {
    const org: Org = { id: randomUUID(), name: input.name.trim().slice(0, 80) || "Workspace", kind: input.kind, createdBy: input.userId, createdAt: now() };
    db.prepare("INSERT INTO orgs (id, name, kind, created_by, created_at, doc) VALUES (?, ?, ?, ?, ?, ?)").run(org.id, org.name, org.kind, org.createdBy, org.createdAt, JSON.stringify(orgDoc(org)));
    db.prepare("INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)").run(org.id, input.userId, org.createdAt);
    return org;
  },
  org(id: string): Org | undefined {
    const r = db.prepare("SELECT * FROM orgs WHERE id = ?").get(id);
    return r ? rowToOrg(r) : undefined;
  },
  listOrgs(): Org[] {
    return (db.prepare("SELECT * FROM orgs ORDER BY created_at DESC").all() as any[]).map(rowToOrg);
  },
  updateOrg(id: string, change: (o: Org) => void): Org | undefined {
    const o = this.org(id);
    if (!o) return undefined;
    change(o);
    saveOrg(o);
    return o;
  },
  /** Deletes an organisation and, with it, its assets, alerts, activity, members and invitations. The ledger keeps its record. */
  deleteOrg(id: string): void {
    db.prepare("DELETE FROM orgs WHERE id = ?").run(id);
  },
  personalOrg(userId: string): Org | undefined {
    const r = db.prepare("SELECT o.* FROM orgs o JOIN memberships m ON m.org_id = o.id WHERE m.user_id = ? AND o.kind = 'personal' AND o.created_by = ? LIMIT 1").get(userId, userId);
    return r ? rowToOrg(r) : undefined;
  },
  /** Organisations a person belongs to, with their role in each. */
  orgsFor(userId: string): { org: Org; role: Role }[] {
    return (db.prepare("SELECT o.*, m.role FROM orgs o JOIN memberships m ON m.org_id = o.id WHERE m.user_id = ? ORDER BY o.kind = 'team', o.created_at").all(userId) as any[]).map((r) => ({ org: rowToOrg(r), role: r.role as Role }));
  },
  role(orgId: string, userId: string): Role | undefined {
    return (db.prepare("SELECT role FROM memberships WHERE org_id = ? AND user_id = ?").get(orgId, userId) as { role: Role } | undefined)?.role;
  },
  members(orgId: string): { userId: string; email: string; name: string; role: Role; since: string; twoStep: boolean }[] {
    return (db.prepare("SELECT m.user_id, m.role, m.created_at, u.doc FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = ? ORDER BY m.created_at").all(orgId) as any[])
      .map((r) => { const u = JSON.parse(r.doc) as User; return { userId: r.user_id, email: u.email, name: u.name, role: r.role, since: r.created_at, twoStep: !!u.totp }; });
  },
  addMember(orgId: string, userId: string, role: Role): void {
    db.prepare("INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(org_id, user_id) DO UPDATE SET role = excluded.role").run(orgId, userId, role, now());
  },
  setRole(orgId: string, userId: string, role: Role): void {
    // Owners and admins always see the whole organisation.
    db.prepare("UPDATE memberships SET role = ?, scoped = CASE WHEN ? IN ('owner','admin') THEN 0 ELSE scoped END WHERE org_id = ? AND user_id = ?").run(role, role, orgId, userId);
    if (role !== "owner" && role !== "admin" && role !== "security") db.prepare("UPDATE department_members SET lead = 0 WHERE org_id = ? AND user_id = ?").run(orgId, userId);
  },
  removeMember(orgId: string, userId: string): void {
    db.prepare("DELETE FROM department_members WHERE org_id = ? AND user_id = ?").run(orgId, userId);
    db.prepare("DELETE FROM memberships WHERE org_id = ? AND user_id = ?").run(orgId, userId);
  },
  createInvite(orgId: string, email: string, role: Role, invitedBy: string, departmentId: string | null = null): { id: string } {
    const id = randomUUID();
    db.prepare("INSERT INTO invites (id, org_id, email, role, invited_by, created_at, department_id) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(org_id, email) DO UPDATE SET role = excluded.role, invited_by = excluded.invited_by, created_at = excluded.created_at, department_id = excluded.department_id")
      .run(id, orgId, email.trim().toLowerCase(), role, invitedBy, now(), departmentId);
    return { id: (db.prepare("SELECT id FROM invites WHERE org_id = ? AND email = ?").get(orgId, email.trim().toLowerCase()) as { id: string }).id };
  },
  invites(orgId: string): { id: string; email: string; role: Role; createdAt: string; departmentId: string | null }[] {
    return (db.prepare("SELECT id, email, role, created_at, department_id FROM invites WHERE org_id = ? ORDER BY created_at DESC").all(orgId) as any[]).map((r) => ({ id: r.id, email: r.email, role: r.role, createdAt: r.created_at, departmentId: r.department_id }));
  },
  /** Invitations waiting for this email, with the organisation's name. */
  invitesForEmail(email: string): { id: string; orgId: string; orgName: string; role: Role; createdAt: string }[] {
    return (db.prepare("SELECT i.id, i.org_id, o.name, i.role, i.created_at FROM invites i JOIN orgs o ON o.id = i.org_id WHERE i.email = ? ORDER BY i.created_at DESC").all(email.trim().toLowerCase()) as any[])
      .map((r) => ({ id: r.id, orgId: r.org_id, orgName: r.name, role: r.role, createdAt: r.created_at }));
  },
  invite(id: string): { id: string; orgId: string; email: string; role: Role; departmentId: string | null } | undefined {
    const r = db.prepare("SELECT id, org_id, email, role, department_id FROM invites WHERE id = ?").get(id) as any;
    return r ? { id: r.id, orgId: r.org_id, email: r.email, role: r.role, departmentId: r.department_id } : undefined;
  },
  deleteInvite(id: string): void {
    db.prepare("DELETE FROM invites WHERE id = ?").run(id);
  },
  /** Counts one scan in the organisation's current period. */
  countScan(orgId: string, period: string): void {
    this.updateOrg(orgId, (o) => {
      if (o.usage?.period !== period) o.usage = { period, scans: 0 };
      o.usage.scans++;
    });
  },

  /* ---------- trials ---------- */

  /** Records that this person has had this kind of trial. False if they already had it. */
  grantTrial(identity: string, kind: "external" | "bashcloud", orgId: string): boolean {
    const r = db.prepare("INSERT INTO trial_grants (identity, kind, org_id, granted_at) VALUES (?, ?, ?, ?) ON CONFLICT(identity) DO NOTHING").run(`${kind}|${identity}`, kind, orgId, now());
    return Number(r.changes) > 0;
  },

  /* ---------- linked identities (Bash Cloud) ---------- */

  identity(provider: string, subject: string): string | undefined {
    return (db.prepare("SELECT user_id FROM identities WHERE provider = ? AND subject = ?").get(provider, subject) as { user_id: string } | undefined)?.user_id;
  },
  identitiesOf(userId: string): { provider: string; subject: string; linkedAt: string }[] {
    return (db.prepare("SELECT provider, subject, linked_at FROM identities WHERE user_id = ?").all(userId) as any[]).map((r) => ({ provider: r.provider, subject: r.subject, linkedAt: r.linked_at }));
  },
  linkIdentity(provider: string, subject: string, userId: string): void {
    db.prepare("INSERT INTO identities (provider, subject, user_id, linked_at) VALUES (?, ?, ?, ?) ON CONFLICT(provider, subject) DO NOTHING").run(provider, subject, userId, now());
  },

  /* ---------- integration events (replay protection and idempotency) ---------- */

  eventSeen(id: string): boolean {
    return !!db.prepare("SELECT 1 FROM integration_events WHERE id = ?").get(id);
  },
  /** Saves an event once; false if this id was already received. */
  saveEvent(e: { id: string; provider: string; type: string; subject: string | null; status: "done" | "pending" | "ignored"; doc: unknown }): boolean {
    const r = db.prepare("INSERT INTO integration_events (id, provider, type, subject, received_at, status, doc) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING").run(e.id, e.provider, e.type, e.subject, now(), e.status, JSON.stringify(e.doc));
    return Number(r.changes) > 0;
  },
  pendingEvents(provider: string, subject: string): { id: string; type: string; doc: any }[] {
    return (db.prepare("SELECT id, type, doc FROM integration_events WHERE provider = ? AND subject = ? AND status = 'pending' ORDER BY received_at").all(provider, subject) as any[]).map((r) => ({ id: r.id, type: r.type, doc: JSON.parse(r.doc) }));
  },
  markEvent(id: string, status: "done" | "ignored"): void {
    db.prepare("UPDATE integration_events SET status = ? WHERE id = ?").run(status, id);
  },
  recentEvents(provider: string, limit = 50): { id: string; type: string; subject: string | null; status: string; receivedAt: string }[] {
    return (db.prepare("SELECT id, type, subject, status, received_at FROM integration_events WHERE provider = ? ORDER BY received_at DESC LIMIT ?").all(provider, limit) as any[]).map((r) => ({ id: r.id, type: r.type, subject: r.subject, status: r.status, receivedAt: r.received_at }));
  },
  hostedAsset(provider: string, externalId: string, orgId: string): string | undefined {
    return (db.prepare("SELECT asset_id FROM hosted_apps WHERE provider = ? AND external_id = ? AND org_id = ?").get(provider, externalId, orgId) as { asset_id: string } | undefined)?.asset_id;
  },
  linkHosted(provider: string, externalId: string, orgId: string, assetId: string): void {
    db.prepare("INSERT INTO hosted_apps (provider, external_id, org_id, asset_id, doc) VALUES (?, ?, ?, ?, '{}') ON CONFLICT DO NOTHING").run(provider, externalId, orgId, assetId);
  },

  /* ---------- assets ---------- */

  /** Assets from before accounts existed go to the admin's organisation. */
  claimUnowned(orgId: string, userId: string): void {
    for (const a of parseAll<Asset>(db.prepare("SELECT doc FROM assets WHERE org_id IS NULL").all())) saveAsset({ ...a, orgId, ownerId: a.ownerId ?? userId });
    for (const r of db.prepare("SELECT id, doc FROM alerts WHERE org_id IS NULL").all() as any[]) db.prepare("UPDATE alerts SET org_id = ?, doc = ? WHERE id = ?").run(orgId, JSON.stringify({ ...JSON.parse(r.doc), orgId }), r.id);
  },

  /** Every asset (monitor and platform admin), or one organisation's. */
  list(orgId?: string): Asset[] {
    const rows = orgId === undefined ? db.prepare("SELECT doc FROM assets").all() : db.prepare("SELECT doc FROM assets WHERE org_id = ?").all(orgId);
    return parseAll<Asset>(rows).sort((a, b) => (b.lastScanAt ?? b.createdAt).localeCompare(a.lastScanAt ?? a.createdAt));
  },
  get(id: string): Asset | undefined {
    return parse<Asset>(db.prepare("SELECT doc FROM assets WHERE id = ?").get(id) as any);
  },
  add(input: { orgId: string; ownerId: string; name: string; kind: AssetKind; target: string; authorized: boolean }): Asset {
    const web = input.kind === "web";
    const asset: Asset = {
      id: randomUUID(),
      orgId: input.orgId,
      ownerId: input.ownerId,
      name: input.name,
      kind: input.kind,
      target: input.target,
      authorized: input.authorized,
      // Only websites need domain-ownership proof.
      verified: !web,
      verifyToken: web ? randomUUID().replace(/-/g, "") : "",
      monitor: false,
      createdAt: now(),
      lastScanAt: null,
      shield: "new",
      counts: countBySeverity([]),
      findings: [],
    };
    db.prepare("INSERT INTO assets (id, org_id, owner_id, created_at, doc) VALUES (?, ?, ?, ?, ?)").run(asset.id, asset.orgId, asset.ownerId ?? null, asset.createdAt, JSON.stringify(asset));
    return asset;
  },
  /** Applies a change to one asset and saves it. */
  updateAsset(id: string, change: (a: Asset) => void): Asset | undefined {
    const a = this.get(id);
    if (!a) return undefined;
    change(a);
    saveAsset(a);
    return a;
  },
  setVerifyRequest(id: string, r: { note: string; contact: string }): void {
    this.updateAsset(id, (a) => { a.verifyRequest = { ...r, at: now(), status: "pending" }; });
  },
  reviewVerifyRequest(id: string, approve: boolean, reason: string, by: string): void {
    this.updateAsset(id, (a) => {
      if (!a.verifyRequest) return;
      a.verifyRequest = { ...a.verifyRequest, status: approve ? "approved" : "declined", reason: reason || undefined, reviewedBy: by, reviewedAt: now() };
      if (approve) { a.verified = true; a.verifiedBy = "team"; }
    });
  },
  setVerified(id: string, verified: boolean, by?: string): Asset | undefined {
    return this.updateAsset(id, (a) => { a.verified = verified; if (by) a.verifiedBy = by; });
  },
  remove(id: string): boolean {
    return Number(db.prepare("DELETE FROM assets WHERE id = ?").run(id).changes) > 0;
  },
  saveScan(id: string, result: ScanResult, byUserId?: string): Asset | undefined {
    const before = this.get(id);
    const asset = this.updateAsset(id, (a) => {
      a.lastScanAt = result.finishedAt;
      a.findings = result.findings;
      a.counts = countBySeverity(result.findings);
      a.shield = shieldFor(result.findings);
      a.filesScanned = result.filesScanned;
      a.shielded = result.findings.some((f) => f.rule === "web.shield.active");
      a.scanQueued = false;
    });
    if (!asset) return undefined;
    const sync = syncScan(asset, result.findings, result.finishedAt);
    // Detective: what changed since the last assessment. The first assessment is the baseline, not news.
    if (asset.orgId && before?.lastScanAt) {
      const reachedNow = asset.shield !== "new", reachedBefore = before.shield !== "new";
      if (!reachedNow && reachedBefore) signal({ orgId: asset.orgId, asset, source: "scan", type: "scan.unreachable", data: { reason: result.findings.find((f) => f.severity !== "info")?.title ?? "The assessment could not reach it." }, at: result.finishedAt });
      else if (reachedNow && !reachedBefore) signal({ orgId: asset.orgId, asset, source: "scan", type: "scan.recovered", at: result.finishedAt });
      if (sync.serious.length) signal({ orgId: asset.orgId, asset, source: "scan", type: "scan.new_serious", data: { opened: sync.serious }, at: result.finishedAt });
    }
    setMeta("scans", String(Number(getMeta("scans") ?? 0) + 1));
    const who = byUserId ?? asset.ownerId;
    if (who) this.updateUser(who, (u) => { u.scans = (u.scans ?? 0) + 1; });
    return asset;
  },
  scanCount(): number {
    return Number(getMeta("scans") ?? 0);
  },
  setMonitor(id: string, on: boolean): Asset | undefined {
    return this.updateAsset(id, (a) => { a.monitor = on; });
  },

  /* ---------- alerts and activity ---------- */

  addAlert(input: Omit<Alert, "id" | "at" | "read">): Alert {
    const alert: Alert = { id: randomUUID(), at: now(), read: false, ...input };
    db.prepare("INSERT INTO alerts (id, org_id, asset_id, at, read, doc) VALUES (?, ?, ?, ?, 0, ?)").run(alert.id, alert.orgId, alert.assetId, alert.at, JSON.stringify(alert));
    return alert;
  },
  listAlerts(orgId?: string, limit = 200): Alert[] {
    const rows = orgId === undefined
      ? db.prepare("SELECT doc, read FROM alerts ORDER BY at DESC LIMIT ?").all(limit)
      : db.prepare("SELECT doc, read FROM alerts WHERE org_id = ? ORDER BY at DESC LIMIT ?").all(orgId, limit);
    return (rows as any[]).map((r) => ({ ...JSON.parse(r.doc), read: !!r.read }));
  },
  unreadAlerts(orgId: string): number {
    return (db.prepare("SELECT COUNT(*) AS n FROM alerts WHERE org_id = ? AND read = 0").get(orgId) as { n: number }).n;
  },
  markAlertsRead(orgId: string): void {
    db.prepare("UPDATE alerts SET read = 1 WHERE org_id = ?").run(orgId);
  },
  /** What happened to an organisation's assets, for its Recent activity. Only real events. */
  addEvent(e: Omit<ActivityEvent, "id" | "at">): void {
    const ev: ActivityEvent = { ...e, id: randomUUID(), at: now() };
    db.prepare("INSERT INTO events (id, org_id, at, doc) VALUES (?, ?, ?, ?)").run(ev.id, ev.orgId, ev.at, JSON.stringify(ev));
  },
  events(orgId: string, limit = 50): ActivityEvent[] {
    return parseAll<ActivityEvent>(db.prepare("SELECT doc FROM events WHERE org_id = ? ORDER BY at DESC LIMIT ?").all(orgId, limit));
  },

  /**
   * Websites that were scanned before their owner proved control of the domain
   * (possible in older versions through monitoring) lose those results and stop
   * being watched until they are verified and scanned with authorization.
   */
  resetUnverifiedScans(): number {
    let n = 0;
    for (const a of this.list()) {
      if (a.kind === "web" && !a.verified && (a.lastScanAt || a.monitor)) {
        this.updateAsset(a.id, (x) => { x.lastScanAt = null; x.findings = []; x.counts = countBySeverity([]); x.shield = "new"; x.monitor = false; });
        n++;
      }
    }
    return n;
  },

  /* ---------- authorization trail and sign-ins ---------- */

  /** Audit record: the operator gave explicit authorization to test a target. */
  logAuthorization(entry: { orgId?: string | null; assetId: string; name: string; kind: string; target: string; ip: string; userId?: string; email?: string; reference?: string }): void {
    const at = now();
    db.prepare("INSERT INTO authorizations (at, org_id, asset_id, doc) VALUES (?, ?, ?, ?)").run(at, entry.orgId ?? null, entry.assetId, JSON.stringify({ ...entry, at }));
  },
  /** The authorization trail, newest first; orgId limits it to one organisation. */
  listAuthorizations(limit = 1000, orgId?: string): any[] {
    const rows = orgId ? db.prepare("SELECT doc FROM authorizations WHERE org_id = ? ORDER BY id DESC LIMIT ?").all(orgId, limit) : db.prepare("SELECT doc FROM authorizations ORDER BY id DESC LIMIT ?").all(limit);
    return parseAll<any>(rows);
  },
  /** The authorization recorded for an asset's scan, at or before a time. */
  authorizationFor(assetId: string, at: string): any {
    return parse<any>(db.prepare("SELECT doc FROM authorizations WHERE asset_id = ? AND at <= ? ORDER BY id DESC LIMIT 1").get(assetId, at) as any)
      ?? parse<any>(db.prepare("SELECT doc FROM authorizations WHERE asset_id = ? ORDER BY id DESC LIMIT 1").get(assetId) as any);
  },
  /** Sign-in history for the admin view. Never stores passwords. */
  logLogin(entry: { ip: string; email: string; event: "login" | "signup" | "code" | "recovery" | "2fa-on" | "2fa-off" | "deleted" | "sso" | "2fa-reset-by-admin" | "deleted-by-admin" | "locked-by-shield" | "passkey" | "attack"; ok: boolean }): void {
    const at = now();
    db.prepare("INSERT INTO logins (at, doc) VALUES (?, ?)").run(at, JSON.stringify({ ...entry, at }));
  },
  listLogins(limit = 500): any[] {
    return parseAll<any>(db.prepare("SELECT doc FROM logins ORDER BY id DESC LIMIT ?").all(limit));
  },
};
