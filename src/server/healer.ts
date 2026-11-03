/**
 * Self-Healer: repairs that go through a policy, never around it.
 *
 * Today it acts on apps hosted on Bash Cloud, with what Bash Cloud can do safely:
 *   shield.block   switch the app's shield to block attacks       low risk
 *   restart        start the current version again                low risk
 *   rollback       deploy an earlier version (by its commit)      medium risk
 *   start          bring a stopped app back                       medium risk
 *   shield.set     put the shield back to an earlier mode         medium risk
 *   isolate        take the app offline                           high risk
 * Any action on an asset the organisation marked critical is critical risk.
 *
 * Every repair has: a unique id, what started it (an incident or a person), the
 * proposed change, its risk, the policy decision and why, the approvals, a
 * validation before running, the execution record, a health check before and
 * after, and how to undo it. The rules:
 *   low       runs at once only if the organisation turned that on; else one approval
 *   medium    runs at once only if turned on; else one approval by an owner or admin
 *   high      one approval by an owner or admin who did not propose it
 *   critical  two different owners or admins who did not propose it, and a written recovery plan
 * An emergency switch stops all of it, per organisation and for the whole
 * installation. A repair runs at most twice (one retry when Bash Cloud could
 * not be reached), never two at once on the same app, and a failure never
 * triggers another repair. Bash Cloud refuses repairs unless the customer
 * allowed them in Bash Cloud, and checks Lucent Shield's signature on each.
 */
import { randomUUID } from "node:crypto";
import { db, tx, getMeta, setMeta } from "./db.ts";
import { store, type Asset, type Org, type User, type Role } from "./store.ts";
import { record } from "./ledger.ts";
import { signMessage } from "./signing.ts";
import type { Incident } from "./detective.ts";

export type Action = "shield.block" | "restart" | "rollback" | "start" | "shield.set" | "isolate";
export type Risk = "low" | "medium" | "high" | "critical";
export type RemStatus = "proposed" | "approved" | "rejected" | "cancelled" | "executing" | "succeeded" | "failed" | "blocked";

export const ACTIONS: Record<Action, { risk: Exclude<Risk, "critical">; label: string; explain: string }> = {
  "shield.block": { risk: "low", label: "Switch the shield to block attacks", explain: "Attacks are stopped at the door instead of only being recorded." },
  restart: { risk: "low", label: "Restart the app", explain: "Starts the same version again. A few seconds of downtime." },
  rollback: { risk: "medium", label: "Roll back to an earlier version", explain: "Deploys the earlier version by its commit; the current one stops when it is live." },
  start: { risk: "medium", label: "Bring the app back online", explain: "Starts the current version of an app that was taken offline." },
  "shield.set": { risk: "medium", label: "Put the shield back to an earlier mode", explain: "Changes how the shield treats attacks (block, watch or off)." },
  isolate: { risk: "high", label: "Take the app offline", explain: "Stops the app so nobody can reach it, for example during an attack." },
};

export interface AutomationPolicy { enabled: boolean; autoLow: boolean; autoMedium: boolean; criticalAssets: string[] }
export const DEFAULT_POLICY: AutomationPolicy = { enabled: true, autoLow: false, autoMedium: false, criticalAssets: [] };

export interface Remediation {
  id: string; orgId: string; assetId: string | null; assetName: string; incidentId: string | null;
  action: Action; risk: Risk; status: RemStatus; createdAt: string; updatedAt: string;
  params: Record<string, unknown>; reason: string;
  proposedBy: { id: string | null; email: string };
  recoveryPlan?: string;
  policy: { decision: "auto" | "approval" | "blocked"; approvalsNeeded: number; approverRoles: Role[]; reasons: string[] };
  approvals: { id: string; email: string; at: string }[];
  validation?: { ok: boolean; checks: string[] };
  execution?: { startedAt: string; finishedAt?: string; attempts: number; result?: unknown; error?: string };
  health?: { before?: Health; after?: Health };
  rollbackRef?: { action: Action; params: Record<string, unknown>; note: string } | null;
  undoOf?: string;
  rejection?: string;
}
export interface Health { ok: boolean; status: number | null; detail: string; at: string }

export class HealerError extends Error {}

/* ---------------- the emergency switches and the policy ---------------- */

export const globalOff = (): boolean => (process.env.LUCENT_AUTOMATION ?? "").trim().toLowerCase() === "off" || getMeta("automation_global") === "off";
export function setGlobal(on: boolean): void { setMeta("automation_global", on ? "on" : "off"); }

export function policyOf(org: Org): AutomationPolicy {
  return { ...DEFAULT_POLICY, ...(org.policy?.automation ?? {}) };
}
export function setPolicy(orgId: string, p: Partial<AutomationPolicy>): AutomationPolicy {
  const org = store.org(orgId)!;
  const next: AutomationPolicy = { ...policyOf(org) };
  if (typeof p.enabled === "boolean") next.enabled = p.enabled;
  if (typeof p.autoLow === "boolean") next.autoLow = p.autoLow;
  if (typeof p.autoMedium === "boolean") next.autoMedium = p.autoMedium;
  if (Array.isArray(p.criticalAssets)) next.criticalAssets = p.criticalAssets.map(String).filter((id) => store.get(id)?.orgId === orgId).slice(0, 500);
  store.updateOrg(orgId, (o) => { o.policy = { ...(o.policy ?? {}), automation: next }; });
  return next;
}

/** The risk of an action on an asset: the action's own, or critical for an asset the organisation marked critical. */
export function riskOf(org: Org, assetId: string | null, action: Action, params: Record<string, unknown> = {}): Risk {
  if (assetId && policyOf(org).criticalAssets.includes(assetId)) return "critical";
  if (action === "shield.set" && params.mode === "block") return "low";
  return ACTIONS[action].risk;
}

/** What the policy says about an action, before anyone approves it. */
export function evaluate(org: Org, asset: Asset | null, action: Action, risk: Risk, bySystem: boolean): Remediation["policy"] {
  const reasons: string[] = [];
  const blocked = (why: string) => ({ decision: "blocked" as const, approvalsNeeded: 0, approverRoles: [] as Role[], reasons: [...reasons, why] });
  if (globalOff()) return blocked("Automation is switched off for the whole installation (emergency switch).");
  const pol = policyOf(org);
  if (!pol.enabled) return blocked("Automation is switched off for this organisation (emergency switch).");
  if (!asset) return blocked("The asset no longer exists.");
  if (asset.provider !== "bashcloud" || !asset.deployment) return blocked("Repairs are only available for apps hosted on Bash Cloud for now.");
  if (!bashCloudSubject(asset)) return blocked("The app's owner has no linked Bash Cloud account.");
  if (risk === "low") {
    if (pol.autoLow && bySystem) return { decision: "auto", approvalsNeeded: 0, approverRoles: [], reasons: ["Low risk and reversible; this organisation lets low-risk repairs run without waiting."] };
    reasons.push("Low risk; needs one approval (owner, admin or security).");
    return { decision: "approval", approvalsNeeded: 1, approverRoles: ["owner", "admin", "security"], reasons };
  }
  if (risk === "medium") {
    if (pol.autoMedium && bySystem) return { decision: "auto", approvalsNeeded: 0, approverRoles: [], reasons: ["Medium risk; this organisation lets medium-risk repairs run after the health checks."] };
    reasons.push("Medium risk; needs one approval by an owner or admin, then health checks.");
    return { decision: "approval", approvalsNeeded: 1, approverRoles: ["owner", "admin"], reasons };
  }
  if (risk === "high") return { decision: "approval", approvalsNeeded: 1, approverRoles: ["owner", "admin"], reasons: ["High risk; needs approval by an owner or admin other than the person who proposed it."] };
  return { decision: "approval", approvalsNeeded: 2, approverRoles: ["owner", "admin"], reasons: ["Critical: the organisation marked this asset critical. Needs two different owners or admins (not the proposer) and a written recovery plan."] };
}

function bashCloudSubject(asset: Asset): string | undefined {
  const ids = [asset.ownerId, store.org(asset.orgId ?? "")?.createdBy].filter(Boolean) as string[];
  for (const id of ids) {
    const sub = store.identitiesOf(id).find((i) => i.provider === "bashcloud")?.subject;
    if (sub) return sub;
  }
  return undefined;
}

/* ---------------- records ---------------- */

const FINAL: RemStatus[] = ["rejected", "cancelled", "succeeded", "failed", "blocked"];

function save(r: Remediation): void {
  const { id, orgId, assetId, incidentId, action, risk, status, createdAt, assetName, ...doc } = r;
  db.prepare("UPDATE remediations SET status = ?, updated_at = ?, doc = ? WHERE id = ?").run(status, new Date().toISOString(), JSON.stringify(doc), id);
}
function event(id: string, kind: string, text: string, actorEmail: string | null = null): void {
  db.prepare("INSERT INTO remediation_events (remediation_id, at, actor_email, kind, text) VALUES (?, ?, ?, ?, ?)").run(id, new Date().toISOString(), actorEmail, kind, text.slice(0, 1000));
}
function rowTo(row: any): Remediation {
  const doc = JSON.parse(row.doc);
  return { ...doc, id: row.id, orgId: row.org_id, assetId: row.asset_id, assetName: row.asset_name ?? "(removed asset)", incidentId: row.incident_id, action: row.action, risk: row.risk, status: row.status, createdAt: row.created_at, updatedAt: row.updated_at };
}
const SELECT = "SELECT r.*, json_extract(a.doc, '$.name') AS asset_name FROM remediations r LEFT JOIN assets a ON a.id = r.asset_id";

export function get(orgId: string, id: string): (Remediation & { timeline: { at: string; actorEmail: string | null; kind: string; text: string }[] }) | undefined {
  const row = db.prepare(`${SELECT} WHERE r.id = ? AND r.org_id = ?`).get(id, orgId);
  if (!row) return undefined;
  const timeline = (db.prepare("SELECT at, actor_email, kind, text FROM remediation_events WHERE remediation_id = ? ORDER BY id").all(id) as any[]).map((e) => ({ at: e.at, actorEmail: e.actor_email, kind: e.kind, text: e.text }));
  return { ...rowTo(row), timeline };
}
export function list(orgId: string, f: { status?: string; incidentId?: string; limit?: number; assetIds?: string[] | null } = {}): Remediation[] {
  const where = ["r.org_id = ?"];
  const args: string[] = [orgId];
  if (f.assetIds) { where.push("r.asset_id IN (SELECT value FROM json_each(?))"); args.push(JSON.stringify(f.assetIds)); }
  if (f.status === "active") where.push("r.status IN ('proposed','approved','executing')");
  else if (f.status && f.status !== "all") { where.push("r.status = ?"); args.push(f.status); }
  if (f.incidentId) { where.push("r.incident_id = ?"); args.push(f.incidentId); }
  return (db.prepare(`${SELECT} WHERE ${where.join(" AND ")} ORDER BY r.created_at DESC LIMIT ${Math.min(f.limit ?? 100, 200)}`).all(...args) as any[]).map(rowTo);
}

/* ---------------- proposing ---------------- */

export interface ProposeInput {
  org: Org; asset: Asset; action: Action; params?: Record<string, unknown>; reason: string;
  by: User | null; incidentId?: string | null; recoveryPlan?: string; undoOf?: string;
}

/** Records a proposed repair (or returns the same one if it is already waiting). Runs it at once when the policy allows. */
export function propose(p: ProposeInput): Remediation {
  if (!(p.action in ACTIONS)) throw new HealerError("Unknown action.");
  const params = cleanParams(p.action, p.params ?? {});
  const key = `${p.asset.id}:${p.action}:${JSON.stringify(params)}:${p.incidentId ?? "manual"}`;
  const waiting = db.prepare("SELECT id FROM remediations WHERE idempotency_key = ? AND status IN ('proposed','approved','executing')").get(key) as { id: string } | undefined;
  if (waiting) return get(p.org.id, waiting.id)!;
  const risk = riskOf(p.org, p.asset.id, p.action, params);
  const policy = evaluate(p.org, p.asset, p.action, risk, !p.by);
  const now = new Date().toISOString();
  const r: Remediation = {
    id: randomUUID(), orgId: p.org.id, assetId: p.asset.id, assetName: p.asset.name, incidentId: p.incidentId ?? null,
    action: p.action, risk, status: policy.decision === "blocked" ? "blocked" : policy.decision === "auto" ? "approved" : "proposed",
    createdAt: now, updatedAt: now, params, reason: p.reason.slice(0, 500),
    proposedBy: p.by ? { id: p.by.id, email: p.by.email } : { id: null, email: "Detective" },
    recoveryPlan: p.recoveryPlan ? String(p.recoveryPlan).slice(0, 2000) : undefined,
    policy, approvals: [], undoOf: p.undoOf,
  };
  // A finished repair with the same key can be proposed again: the key then carries the time.
  const finalKey = db.prepare("SELECT 1 FROM remediations WHERE idempotency_key = ?").get(key) ? `${key}:${now}` : key;
  const { id, orgId, assetId, incidentId, action, status, createdAt, assetName, ...doc } = r;
  db.prepare("INSERT INTO remediations (id, org_id, asset_id, incident_id, action, risk, status, idempotency_key, created_at, updated_at, doc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").run(id, orgId, assetId, incidentId, action, risk, status, finalKey, now, now, JSON.stringify(doc));
  event(id, "proposed", `${r.proposedBy.email} proposed: ${ACTIONS[p.action].label}${params.commit ? ` (${String(params.commit).slice(0, 7)})` : ""}. ${r.reason}`, p.by?.email ?? null);
  event(id, "policy", `${policy.decision === "auto" ? "Allowed to run now" : policy.decision === "blocked" ? "Blocked" : "Waiting for approval"}: ${policy.reasons.join(" ")}`);
  record({ action: "remediation.proposed", orgId, actorId: p.by?.id, actorEmail: r.proposedBy.email, target: p.asset.target, detail: { remediation: id, action: p.action, risk, decision: policy.decision, incident: incidentId } });
  if (r.status === "approved") void execute(orgId, id);
  return get(orgId, id)!;
}

function cleanParams(action: Action, params: Record<string, unknown>): Record<string, unknown> {
  if (action === "rollback") {
    const commit = String(params.commit ?? "").trim();
    if (!/^[0-9a-f]{7,40}$/i.test(commit)) throw new HealerError("Choose the version (commit) to roll back to.");
    return { commit: commit.toLowerCase() };
  }
  if (action === "shield.set") {
    const mode = String(params.mode ?? "");
    if (!["block", "watch", "off"].includes(mode)) throw new HealerError("Choose block, watch or off.");
    return { mode };
  }
  return {};
}

/* ---------------- deciding ---------------- */

export function approve(orgId: string, id: string, by: User, role: Role, recoveryPlan?: string): Remediation {
  const r = get(orgId, id);
  if (!r) throw new HealerError("Not found.");
  if (r.status !== "proposed") throw new HealerError(`This repair is ${r.status}, so it cannot be approved.`);
  if (!r.policy.approverRoles.includes(role)) throw new HealerError(`Your role (${role}) cannot approve a ${r.risk}-risk repair.`);
  if ((r.risk === "high" || r.risk === "critical") && r.proposedBy.id === by.id) throw new HealerError("Someone other than the person who proposed it must approve a high-risk or critical repair.");
  if (r.approvals.some((a) => a.id === by.id)) throw new HealerError("You have already approved it; a second approval must come from someone else.");
  const plan = String(recoveryPlan ?? "").trim();
  if (r.risk === "critical" && !r.recoveryPlan && plan.length < 20) throw new HealerError("A critical repair needs a written recovery plan: what to do if it makes things worse (at least 20 characters).");
  if (plan && !r.recoveryPlan) r.recoveryPlan = plan.slice(0, 2000);
  r.approvals.push({ id: by.id, email: by.email, at: new Date().toISOString() });
  const enough = r.approvals.length >= r.policy.approvalsNeeded;
  if (enough) r.status = "approved";
  save(r);
  event(id, "approved", `Approved by ${by.email} (${r.approvals.length} of ${r.policy.approvalsNeeded}).`, by.email);
  record({ action: "remediation.approved", orgId, actorId: by.id, actorEmail: by.email, target: r.assetName, detail: { remediation: id, action: r.action, risk: r.risk, approvals: r.approvals.length, needed: r.policy.approvalsNeeded } });
  if (enough) void execute(orgId, id);
  return get(orgId, id)!;
}

export function reject(orgId: string, id: string, by: User, reason: string, cancel = false): Remediation {
  const r = get(orgId, id);
  if (!r) throw new HealerError("Not found.");
  if (!["proposed", "approved"].includes(r.status)) throw new HealerError(`This repair is ${r.status}; it can no longer be ${cancel ? "cancelled" : "rejected"}.`);
  r.status = cancel ? "cancelled" : "rejected";
  r.rejection = String(reason ?? "").trim().slice(0, 500) || undefined;
  save(r);
  event(id, r.status, `${cancel ? "Cancelled" : "Rejected"} by ${by.email}${r.rejection ? `: ${r.rejection}` : ""}.`, by.email);
  record({ action: `remediation.${r.status}`, orgId, actorId: by.id, actorEmail: by.email, target: r.assetName, detail: { remediation: id, reason: r.rejection } });
  return get(orgId, id)!;
}

/* ---------------- executing ---------------- */

const HEALTH_WAIT_MS = () => Math.max(1000, Number(process.env.LUCENT_HEALTH_WAIT_MS) || 90_000);

async function probe(url: string): Promise<Health> {
  const at = new Date().toISOString();
  try {
    const r = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(8000) });
    return { ok: r.status < 500, status: r.status, detail: r.status < 500 ? `Answered ${r.status}.` : `Answered ${r.status}, a server error.`, at };
  } catch (err) {
    return { ok: false, status: null, detail: `No answer: ${err instanceof Error ? err.message : String(err)}`.slice(0, 200), at };
  }
}

async function callBashCloud(r: Remediation, asset: Asset): Promise<{ status: number; body: any }> {
  const base = (process.env.LUCENT_BASHCLOUD_URL ?? "").trim().replace(/\/+$/, "");
  if (!base) throw new HealerError("Lucent Shield is not connected to Bash Cloud.");
  const iat = Math.floor(Date.now() / 1000);
  const token = signMessage({ iss: "lucent-shield", aud: "bashcloud", typ: "action", iat, exp: iat + 120, jti: `${r.id}:${(r.execution?.attempts ?? 0)}`, sub: bashCloudSubject(asset), serviceId: asset.deployment!.serviceId, action: r.action, params: r.params, remediation: r.id, risk: r.risk });
  const res = await fetch(`${base}/api/lucent/actions`, { method: "POST", headers: { "content-type": "text/plain" }, body: token, signal: AbortSignal.timeout(20_000) });
  let body: any = null;
  try { body = await res.json(); } catch { /* not JSON */ }
  return { status: res.status, body };
}

const running = new Set<string>();

/** Runs an approved repair once its checks pass. Safe to call twice: only one run happens. */
export async function execute(orgId: string, id: string): Promise<void> {
  if (running.has(id)) return;
  running.add(id);
  try {
    let r = get(orgId, id);
    if (!r || r.status !== "approved") return;
    const asset = r.assetId ? store.get(r.assetId) : undefined;
    const org = store.org(orgId)!;
    // The emergency switches are checked again right before acting.
    const now = evaluate(org, asset ?? null, r.action, r.risk, false);
    if (now.decision === "blocked") {
      r.status = "blocked"; save(r);
      event(id, "blocked", `Not run: ${now.reasons.at(-1)}`);
      record({ action: "remediation.blocked", orgId, target: r.assetName, detail: { remediation: id, reason: now.reasons.at(-1) } });
      return;
    }
    // One repair at a time per app.
    const claimed = tx(() => {
      const busy = db.prepare("SELECT 1 FROM remediations WHERE asset_id = ? AND status = 'executing' AND id != ?").get(r!.assetId, id);
      if (busy) return false;
      return Number(db.prepare("UPDATE remediations SET status = 'executing', updated_at = ? WHERE id = ? AND status = 'approved'").run(new Date().toISOString(), id).changes) === 1;
    });
    if (!claimed) { event(id, "waiting", "Another repair is running on this app; this one will wait for the next attempt."); setTimeout(() => void execute(orgId, id), 10_000).unref?.(); return; }
    r = get(orgId, id)!;
    const checks = validate(r, asset!);
    r.validation = { ok: checks.every((c) => !c.startsWith("✗")), checks };
    r.health = { before: await probe(asset!.target) };
    r.execution = { startedAt: new Date().toISOString(), attempts: 0 };
    if (!r.validation.ok) {
      r.status = "failed"; r.execution.finishedAt = new Date().toISOString(); r.execution.error = "Validation failed.";
      save(r); event(id, "failed", `Not run: ${checks.filter((c) => c.startsWith("✗")).join(" ")}`);
      record({ action: "remediation.failed", orgId, target: r.assetName, detail: { remediation: id, stage: "validation" } });
      return;
    }
    save(r);
    event(id, "executing", `Running: ${ACTIONS[r.action].label}. Health before: ${r.health.before!.detail}`);
    // At most two attempts, and only when Bash Cloud could not be reached or failed on its side.
    let out: { status: number; body: any } | null = null, error = "";
    for (let attempt = 1; attempt <= 2; attempt++) {
      r.execution.attempts = attempt;
      try {
        out = await callBashCloud(r, asset!);
        if (out.status < 500) break;
        error = out.body?.error ?? `Bash Cloud answered ${out.status}.`;
      } catch (err) { error = err instanceof Error ? err.message : String(err); out = null; }
      if (attempt === 1) await new Promise((res) => setTimeout(res, 1500));
    }
    if (!out || out.status >= 300 || !out.body?.ok) {
      r.status = "failed"; r.execution.finishedAt = new Date().toISOString(); r.execution.error = (out?.body?.error ?? error ?? "Bash Cloud refused the repair.").slice(0, 400);
      save(r); event(id, "failed", `Failed: ${r.execution.error} Nothing else was attempted.`);
      record({ action: "remediation.failed", orgId, target: r.assetName, detail: { remediation: id, error: r.execution.error, attempts: r.execution.attempts } });
      return;
    }
    r.execution.result = out.body.result ?? null;
    r.rollbackRef = undoFor(r, out.body.before ?? {});
    // Health after: an app taken offline should stop answering; anything else should answer again.
    const wantUp = r.action !== "isolate";
    const until = Date.now() + HEALTH_WAIT_MS();
    let after = await probe(asset!.target);
    while ((after.ok !== wantUp) && Date.now() < until) {
      await new Promise((res) => setTimeout(res, Math.min(3000, HEALTH_WAIT_MS() / 4)));
      after = await probe(asset!.target);
    }
    r.health.after = after;
    r.execution.finishedAt = new Date().toISOString();
    const healthy = after.ok === wantUp;
    r.status = healthy ? "succeeded" : "failed";
    if (!healthy) r.execution.error = wantUp ? "The app did not answer properly after the repair." : "The app still answers after being taken offline.";
    save(r);
    event(id, r.status, healthy ? `Done. Health after: ${after.detail}${r.rollbackRef ? ` To undo: ${r.rollbackRef.note}` : ""}` : `${r.execution.error} Health after: ${after.detail} Nothing else was attempted; a person should look.`);
    record({ action: `remediation.${r.status}`, orgId, target: r.assetName, detail: { remediation: id, action: r.action, healthBefore: r.health.before?.ok, healthAfter: after.ok, undo: r.rollbackRef?.action ?? null } });
    if (r.incidentId) db.prepare("INSERT INTO incident_events (incident_id, at, actor_email, kind, text) VALUES (?, ?, NULL, 'remediation', ?)").run(r.incidentId, new Date().toISOString(), `Repair ${healthy ? "done" : "failed"}: ${ACTIONS[r.action].label}.`);
  } catch (err) {
    console.error("healer:", err instanceof Error ? err.message : err);
  } finally {
    running.delete(id);
  }
}

function validate(r: Remediation, asset: Asset): string[] {
  const c: string[] = [];
  c.push(asset.provider === "bashcloud" ? "✓ Hosted on Bash Cloud." : "✗ Not hosted on Bash Cloud.");
  if (r.action === "rollback") {
    const cur = asset.deployment?.commit ?? "";
    c.push(cur && cur.startsWith(String(r.params.commit)) ? "✗ That version is already the one running." : `✓ Rolling back from ${cur.slice(0, 7) || "the current version"} to ${String(r.params.commit).slice(0, 7)}.`);
  }
  if (r.risk === "critical") c.push(r.recoveryPlan ? "✓ Recovery plan written." : "✗ No recovery plan.");
  c.push(r.approvals.length >= r.policy.approvalsNeeded ? `✓ ${r.approvals.length || "No"} approval${r.approvals.length === 1 ? "" : "s"} (${r.policy.decision === "auto" ? "allowed by policy" : `${r.policy.approvalsNeeded} needed`}).` : "✗ Not enough approvals.");
  c.push("✓ Bash Cloud will check Lucent Shield's signature and the customer's permission again.");
  return c;
}

/** How to reverse a repair, from what Bash Cloud reported just before it acted. */
function undoFor(r: Remediation, before: { shieldMode?: string; commit?: string; running?: boolean }): Remediation["rollbackRef"] {
  if (r.action === "shield.block" || r.action === "shield.set") return before.shieldMode && before.shieldMode !== (r.params.mode ?? "block") ? { action: "shield.set", params: { mode: before.shieldMode }, note: `put the shield back to ${before.shieldMode}.` } : null;
  if (r.action === "rollback") return before.commit ? { action: "rollback", params: { commit: before.commit }, note: `deploy ${before.commit.slice(0, 7)} again.` } : null;
  if (r.action === "isolate") return { action: "start", params: {}, note: "bring the app back online." };
  return null;
}

/** Proposes the undo of a finished repair. It goes through the same policy. */
export function undo(orgId: string, id: string, by: User): Remediation {
  const r = get(orgId, id);
  if (!r) throw new HealerError("Not found.");
  if (r.status !== "succeeded" || !r.rollbackRef) throw new HealerError("Only a finished repair with an undo can be undone.");
  const asset = r.assetId ? store.get(r.assetId) : undefined;
  if (!asset) throw new HealerError("The asset no longer exists.");
  return propose({ org: store.org(orgId)!, asset, action: r.rollbackRef.action, params: r.rollbackRef.params, reason: `Undo of an earlier repair: ${ACTIONS[r.action].label}.`, by, incidentId: r.incidentId, undoOf: r.id });
}

/* ---------------- suggestions from Detective ---------------- */

/** The commit that was live before the latest deployment, from Bash Cloud's deployment signals. */
function previousCommit(assetId: string): string | null {
  const known = store.get(assetId)?.deployment?.previousCommit;
  if (known) return known;
  const rows = db.prepare("SELECT doc FROM signals WHERE asset_id = ? AND type = 'deploy.succeeded' ORDER BY at DESC LIMIT 10").all(assetId) as { doc: string }[];
  const commits = rows.map((x) => String(JSON.parse(x.doc).commit ?? "")).filter(Boolean);
  const latest = commits[0];
  return commits.find((c) => c !== latest) ?? null;
}

/** When Detective opens an incident it can act on, a repair is proposed (not run, unless the policy allows). */
export function suggest(inc: Incident): Remediation | null {
  if (!inc.assetId || inc.status === "resolved") return null;
  const asset = store.get(inc.assetId);
  const org = store.org(inc.orgId);
  if (!asset || !org || asset.provider !== "bashcloud") return null;
  if (list(org.id, { incidentId: inc.id }).length) return null;
  const t = inc.diagnosis.totals ?? {};
  try {
    if (inc.rule === "attacks" && (t.reached ?? 0) > 0) return propose({ org, asset, action: "shield.block", reason: "Attack requests reached the app because its shield only watches. Blocking stops them at the door.", by: null, incidentId: inc.id });
    if (inc.rule === "availability" && inc.classification === "application_defect" && /after a deployment/.test(inc.diagnosis.title)) {
      const commit = previousCommit(asset.id);
      const dependency = /could not reach a service/.test(inc.diagnosis.probableCause);
      if (commit) return propose({ org, asset, action: "rollback", params: { commit }, reason: dependency
        ? `The app failed soon after a deployment, with an error saying it could not reach a service it depends on. Rolling back to ${commit.slice(0, 7)} helps if the new version points to the wrong address; if that service itself is down, it will not. Check the service first.`
        : `The app failed soon after a deployment. Rolling back to ${commit.slice(0, 7)}, the version that was running before, should restore service while the new version is investigated.`, by: null, incidentId: inc.id });
    }
    if (inc.rule === "availability" && !/after a deployment|deployment of/.test(inc.diagnosis.title)) return propose({ org, asset, action: "restart", reason: "The app stopped or keeps failing with no recent deployment. A restart often restores service while the cause is found.", by: null, incidentId: inc.id });
  } catch { /* nothing to propose */ }
  return null;
}

export function isFinal(s: RemStatus): boolean { return FINAL.includes(s); }
