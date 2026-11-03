/**
 * Findings as records with a life.
 *
 * Every assessment is compared with the findings already known for that asset:
 *  - a problem seen for the first time is opened;
 *  - a problem seen again keeps its status, owner and history (and is reopened
 *    if it had been fixed: it came back);
 *  - a problem that a successful assessment no longer finds is marked fixed,
 *    with the date: the fix is confirmed by evidence, not by someone's word.
 * People can only move a finding between open, in progress and accepted risk
 * (accepting needs a reason and an owner or admin). "Fixed" is only ever set
 * by an assessment. An assessment that could not reach the asset changes nothing.
 *
 * A finding is recognised across assessments by a fingerprint of its rule,
 * place, title and evidence, so moving code up or down a file does not make
 * it look new. Informational notes are not tracked.
 */
import { createHash, randomUUID } from "node:crypto";
import { db, tx } from "./db.ts";
import { shieldFor } from "../engine.ts";
import type { Finding } from "../types.ts";
import type { Asset } from "./store.ts";

export type FindingStatus = "open" | "in_progress" | "accepted" | "fixed";
export const MANUAL_STATUSES: FindingStatus[] = ["open", "in_progress", "accepted"];

export interface TrackedFinding extends Finding {
  id: string;
  orgId: string;
  assetId: string;
  assetName: string;
  status: FindingStatus;
  assigneeId: string | null;
  assigneeEmail: string | null;
  firstSeen: string;
  lastSeen: string;
  fixedAt: string | null;
  acceptedReason?: string;
}
export interface FindingEvent { at: string; actorEmail: string | null; kind: string; text: string }

const SEV_RANK = "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END";

export function fingerprint(f: Finding): string {
  const evidence = String(f.evidence ?? "").replace(/\s+/g, " ").trim().slice(0, 300);
  return createHash("sha256").update([f.rule, f.location ?? "", f.title, evidence].join("\u0000")).digest("hex").slice(0, 32);
}

function event(findingId: string, kind: string, text: string, actor?: { id: string; email: string } | null, at = new Date().toISOString()): void {
  db.prepare("INSERT INTO finding_events (finding_id, at, actor_id, actor_email, kind, text) VALUES (?, ?, ?, ?, ?, ?)").run(findingId, at, actor?.id ?? null, actor?.email ?? null, kind, text.slice(0, 1000));
}

/** Compares one assessment with what is known. Returns how many findings were opened, reopened and confirmed fixed. */
export function syncScan(asset: Asset, findings: Finding[], at: string): { opened: number; reopened: number; fixed: number; serious: { id: string; title: string; severity: string; rule: string }[] } {
  const out = { opened: 0, reopened: 0, fixed: 0, serious: [] as { id: string; title: string; severity: string; rule: string }[] };
  if (!asset.orgId) return out;
  const reached = shieldFor(findings) !== "new";
  if (!reached) return out;
  const day = at.slice(0, 10);
  return tx(() => {
    const known = new Map((db.prepare("SELECT id, fingerprint, status FROM findings WHERE asset_id = ?").all(asset.id) as any[]).map((r) => [r.fingerprint as string, r]));
    const seen = new Set<string>();
    for (const f of findings) {
      if (f.severity === "info") continue;
      const fp = fingerprint(f);
      if (seen.has(fp)) continue;
      seen.add(fp);
      const row = known.get(fp);
      if (row) {
        const reopen = row.status === "fixed";
        db.prepare(`UPDATE findings SET last_seen = ?, severity = ?, doc = ?${reopen ? ", status = 'open', fixed_at = NULL" : ""} WHERE id = ?`).run(at, f.severity, JSON.stringify(f), row.id);
        if (reopen) { event(row.id, "reopened", `Found again in the assessment of ${day}, after it had been fixed.`, null, at); out.reopened++; if (f.severity === "critical" || f.severity === "high") out.serious.push({ id: row.id, title: f.title, severity: f.severity, rule: f.rule }); }
      } else {
        const id = randomUUID();
        db.prepare("INSERT INTO findings (id, org_id, asset_id, fingerprint, rule, severity, status, first_seen, last_seen, doc) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)").run(id, asset.orgId, asset.id, fp, f.rule, f.severity, at, at, JSON.stringify(f));
        event(id, "opened", `Found in the assessment of ${day}.`, null, at);
        out.opened++;
        if (f.severity === "critical" || f.severity === "high") out.serious.push({ id, title: f.title, severity: f.severity, rule: f.rule });
      }
    }
    for (const [fp, row] of known) {
      if (seen.has(fp) || row.status === "fixed") continue;
      db.prepare("UPDATE findings SET status = 'fixed', fixed_at = ? WHERE id = ?").run(at, row.id);
      event(row.id, "fixed", `Not found in the assessment of ${day}: confirmed fixed.`, null, at);
      out.fixed++;
    }
    return out;
  });
}

function rowTo(r: any): TrackedFinding {
  const d = JSON.parse(r.doc);
  return { ...d, id: r.id, orgId: r.org_id, assetId: r.asset_id, assetName: r.asset_name ?? "", severity: r.severity, status: r.status, assigneeId: r.assignee_id, assigneeEmail: r.assignee_email ?? null, firstSeen: r.first_seen, lastSeen: r.last_seen, fixedAt: r.fixed_at, acceptedReason: r.accepted_reason ?? undefined };
}
const SELECT = `SELECT f.*, json_extract(a.doc, '$.name') AS asset_name, u.email AS assignee_email, json_extract(f.doc, '$._acceptedReason') AS accepted_reason
  FROM findings f JOIN assets a ON a.id = f.asset_id LEFT JOIN users u ON u.id = f.assignee_id`;

export interface ListFilter { status?: string; severity?: string; assetId?: string; assigneeId?: string; q?: string; limit?: number; offset?: number; assetIds?: string[] | null }

/** One organisation's findings, worst and oldest first. "active" means open or in progress. */
export function list(orgId: string, f: ListFilter = {}): { findings: TrackedFinding[]; total: number } {
  const where = ["f.org_id = ?"];
  const args: (string | number)[] = [orgId];
  if (f.status === "active") where.push("f.status IN ('open','in_progress')");
  else if (f.status && ["open", "in_progress", "accepted", "fixed"].includes(f.status)) { where.push("f.status = ?"); args.push(f.status); }
  if (f.severity && ["critical", "high", "medium", "low"].includes(f.severity)) { where.push("f.severity = ?"); args.push(f.severity); }
  if (f.assetId) { where.push("f.asset_id = ?"); args.push(f.assetId); }
  // Members limited to departments: only their assets.
  if (f.assetIds) { where.push("f.asset_id IN (SELECT value FROM json_each(?))"); args.push(JSON.stringify(f.assetIds)); }
  if (f.assigneeId === "none") where.push("f.assignee_id IS NULL");
  else if (f.assigneeId) { where.push("f.assignee_id = ?"); args.push(f.assigneeId); }
  if (f.q) { where.push("(json_extract(f.doc, '$.title') LIKE ? OR json_extract(f.doc, '$.location') LIKE ?)"); const like = `%${f.q.replace(/[%_]/g, "").slice(0, 100)}%`; args.push(like, like); }
  const limit = Math.min(Math.max(1, f.limit ?? 50), 200);
  const offset = Math.max(0, f.offset ?? 0);
  const total = (db.prepare(`SELECT COUNT(*) AS n FROM findings f WHERE ${where.join(" AND ")}`).get(...args) as { n: number }).n;
  const rows = db.prepare(`${SELECT} WHERE ${where.join(" AND ")} ORDER BY f.status = 'fixed', ${SEV_RANK}, f.first_seen LIMIT ${limit} OFFSET ${offset}`).all(...args) as any[];
  return { findings: rows.map(rowTo), total };
}

/** One finding of this organisation, with its history; undefined for anyone else's. */
export function get(orgId: string, id: string): (TrackedFinding & { history: FindingEvent[] }) | undefined {
  const r = db.prepare(`${SELECT} WHERE f.id = ? AND f.org_id = ?`).get(id, orgId);
  if (!r) return undefined;
  const history = (db.prepare("SELECT at, actor_email, kind, text FROM finding_events WHERE finding_id = ? ORDER BY id").all(id) as any[]).map((e) => ({ at: e.at, actorEmail: e.actor_email, kind: e.kind, text: e.text }));
  return { ...rowTo(r), history };
}

export class FindingError extends Error {}
const LABEL: Record<FindingStatus, string> = { open: "Open", in_progress: "In progress", accepted: "Risk accepted", fixed: "Fixed" };

/** A person moves a finding: open, in progress, or accepted risk (with a reason). Never to fixed. */
export function setStatus(orgId: string, id: string, status: FindingStatus, actor: { id: string; email: string }, reason?: string): TrackedFinding {
  const cur = get(orgId, id);
  if (!cur) throw new FindingError("Not found.");
  if (!MANUAL_STATUSES.includes(status)) throw new FindingError("A finding is marked fixed only when an assessment no longer finds it. Fix it, then scan again.");
  if (cur.status === "fixed") throw new FindingError("This finding is already confirmed fixed. If it comes back, the next assessment reopens it.");
  if (cur.status === status) return cur;
  const why = String(reason ?? "").trim().slice(0, 500);
  if (status === "accepted" && why.length < 10) throw new FindingError("Say why the risk is accepted (at least 10 characters). It is kept in the finding's history and the Trust Ledger.");
  const doc = { ...JSON.parse((db.prepare("SELECT doc FROM findings WHERE id = ?").get(id) as any).doc), _acceptedReason: status === "accepted" ? why : undefined };
  db.prepare("UPDATE findings SET status = ?, doc = ? WHERE id = ?").run(status, JSON.stringify(doc), id);
  event(id, "status", `${LABEL[cur.status]} → ${LABEL[status]}${why ? `: ${why}` : ""}`, actor);
  return get(orgId, id)!;
}

export function assign(orgId: string, id: string, assignee: { id: string; email: string } | null, actor: { id: string; email: string }): TrackedFinding {
  const cur = get(orgId, id);
  if (!cur) throw new FindingError("Not found.");
  db.prepare("UPDATE findings SET assignee_id = ? WHERE id = ?").run(assignee?.id ?? null, id);
  event(id, "assigned", assignee ? `Assigned to ${assignee.email}` : "Unassigned", actor);
  return get(orgId, id)!;
}

export function comment(orgId: string, id: string, text: string, actor: { id: string; email: string }): void {
  if (!get(orgId, id)) throw new FindingError("Not found.");
  const t = String(text ?? "").trim();
  if (!t) throw new FindingError("Write something first.");
  event(id, "comment", t.slice(0, 1000), actor);
}

/** Numbers about how an organisation handles its findings. Every one is computed from the records. */
export function metrics(orgId: string, now = Date.now(), assetIds: string[] | null = null) {
  // Members limited to departments: only their assets.
  const S = assetIds ? " AND asset_id IN (SELECT value FROM json_each(?))" : "";
  const A = assetIds ? [JSON.stringify(assetIds)] : [];
  const counts = db.prepare(`SELECT status, severity, COUNT(*) AS n FROM findings WHERE org_id = ?${S} GROUP BY status, severity`).all(orgId, ...A) as { status: FindingStatus; severity: string; n: number }[];
  const by = (pred: (r: { status: FindingStatus; severity: string }) => boolean) => counts.filter(pred).reduce((n, r) => n + r.n, 0);
  const activeBySeverity = Object.fromEntries(["critical", "high", "medium", "low"].map((s) => [s, by((r) => r.severity === s && (r.status === "open" || r.status === "in_progress"))]));
  const since90 = new Date(now - 90 * 86_400_000).toISOString();
  const since30 = new Date(now - 30 * 86_400_000).toISOString();
  const fixed90 = db.prepare(`SELECT first_seen, fixed_at FROM findings WHERE org_id = ?${S} AND status = 'fixed' AND fixed_at >= ?`).all(orgId, ...A, since90) as { first_seen: string; fixed_at: string }[];
  const days = fixed90.map((r) => (Date.parse(r.fixed_at) - Date.parse(r.first_seen)) / 86_400_000);
  const oldest = db.prepare(`SELECT MIN(first_seen) AS t FROM findings WHERE org_id = ?${S} AND status IN ('open','in_progress') AND severity IN ('critical','high')`).get(orgId, ...A) as { t: string | null };
  return {
    active: by((r) => r.status === "open" || r.status === "in_progress"),
    activeBySeverity,
    inProgress: by((r) => r.status === "in_progress"),
    accepted: by((r) => r.status === "accepted"),
    fixedLast30: (db.prepare(`SELECT COUNT(*) AS n FROM findings WHERE org_id = ?${S} AND status = 'fixed' AND fixed_at >= ?`).get(orgId, ...A, since30) as { n: number }).n,
    /** Average days from first found to confirmed fixed, over fixes in the last 90 days. null: no fixes yet. */
    meanDaysToFix: days.length ? Math.round((days.reduce((a, b) => a + b, 0) / days.length) * 10) / 10 : null,
    fixesMeasured: days.length,
    oldestCriticalOrHighDays: oldest.t ? Math.floor((now - Date.parse(oldest.t)) / 86_400_000) : null,
    unassignedActive: (db.prepare(`SELECT COUNT(*) AS n FROM findings WHERE org_id = ?${S} AND status IN ('open','in_progress') AND assignee_id IS NULL`).get(orgId, ...A) as { n: number }).n,
  };
}
