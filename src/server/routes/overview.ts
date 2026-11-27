// The Overview: every number on it comes from the organisation's own records,
// limited to what this person may see. Nothing is estimated or made up; a
// figure with nothing behind it yet is null, and the page says so.
import { db } from "../db.ts";
import { store, type Asset } from "../store.ts";
import { json } from "../http.ts";
import { can } from "../access.ts";
import { metrics as findingMetrics, list as findingList } from "../findings.ts";
import { metrics as incidentMetrics, list as incidentList } from "../detective.ts";
import { evaluate, FRAMEWORKS, type Framework } from "../compliance.ts";
import { ledgerCount, list as ledgerList } from "../ledger.ts";
import { INTERVAL_MIN } from "../monitor.ts";
import { assetScope, sees, type Ctx } from "./ctx.ts";

const DAY = 86_400_000;
type Health = "healthy" | "warning" | "critical" | "unassessed";
const health = (a: Asset): Health => (!a.lastScanAt || a.shield === "new" ? "unassessed" : a.shield === "exposed" ? "critical" : a.shield === "at_risk" ? "warning" : "healthy");
const group = (a: Asset) => (a.provider === "bashcloud" ? "bashcloud" : a.kind === "cloud" ? (a.cloud?.provider ?? "aws") : a.kind === "host" ? "servers" : a.kind === "web" ? "websites" : a.kind === "repo" ? "code" : "other");

/** What happened, newest first, as short lines with a level. */
function feed(ctx: Ctx, ids: Set<string> | null) {
  const out: { at: string; level: "info" | "success" | "warn"; text: string }[] = [];
  const S = ids ? " AND asset_id IN (SELECT value FROM json_each(?))" : "";
  const A = ids ? [JSON.stringify([...ids])] : [];
  const names = new Map(store.list(ctx.org.id).map((a) => [a.id, a.name]));
  for (const s of db.prepare(`SELECT asset_id, at, type, doc FROM signals WHERE org_id = ?${S} ORDER BY at DESC LIMIT 12`).all(ctx.org.id, ...A) as any[]) {
    const d = JSON.parse(s.doc), n = names.get(s.asset_id) ?? "an app";
    const line: Record<string, [string, "info" | "success" | "warn"]> = {
      "deploy.succeeded": [`New version of ${n} deployed${d.commit ? ` (${String(d.commit).slice(0, 7)})` : ""}`, "success"],
      "deploy.failed": [`Deployment of ${n} failed`, "warn"],
      "app.crashed": [`${n} crashed`, "warn"],
      "app.restarted": [`${n} restarted`, "info"],
      "shield.attacks": [`${d.blocked ?? 0} attacks on ${n} blocked by the shield${d.passed ? `, ${d.passed} let through` : ""}`, d.passed ? "warn" : "info"],
      "scan.new_serious": [`New serious problem in ${n}`, "warn"],
      "scan.unreachable": [`${n} did not answer the assessment`, "warn"],
      "scan.recovered": [`${n} answers again`, "success"],
    };
    const [text, level] = line[s.type] ?? [`${s.type} from ${n}`, "info"];
    out.push({ at: s.at, level, text });
  }
  for (const e of store.events(ctx.org.id, 40).filter((e) => !ids || ids.has(e.assetId)).slice(0, 12)) {
    out.push({ at: e.at, level: e.shield === "exposed" ? "warn" : e.type === "scan" || e.type === "autoscan" || e.type === "protect-on" || e.type === "verified" ? "success" : "info", text: e.text });
  }
  return out.sort((a, b) => b.at.localeCompare(a.at)).slice(0, 12);
}

export async function overviewRoutes(ctx: Ctx): Promise<boolean> {
  const { res, path, method, org, url, role } = ctx;
  if (method !== "GET") return false;

  if (path === "/api/v1/overview") {
    const scope = assetScope(ctx);
    const ids = scope ? new Set(scope) : null;
    const assets = store.list(org.id).filter((a) => a.kind !== "artifact" && sees(ctx, a.id));
    const assessed = assets.filter((a) => health(a) !== "unassessed");
    const counts = { healthy: 0, warning: 0, critical: 0, unassessed: 0 } as Record<Health, number>;
    const groups: Record<string, { count: number; healthy: number; warning: number; critical: number; unassessed: number; regions?: string[] }> = {};
    for (const a of assets) {
      const h = health(a); counts[h]++;
      const g = (groups[group(a)] ??= { count: 0, healthy: 0, warning: 0, critical: 0, unassessed: 0 });
      g.count++; g[h]++;
      if (a.kind === "cloud" && a.cloud?.provider !== "azure" && a.cloud?.provider !== "gcp" && a.cloud?.inventory?.regions) g.regions = [...new Set([...(g.regions ?? []), ...a.cloud.inventory.regions])];
    }
    const fm = findingMetrics(org.id, Date.now(), scope);
    const im = incidentMetrics(org.id, Date.now(), scope);
    const since90 = new Date(Date.now() - 90 * DAY).toISOString();
    const rem = db.prepare(`SELECT status, COUNT(*) AS n FROM remediations WHERE org_id = ? AND status IN ('succeeded','failed') AND updated_at >= ?${scope ? " AND asset_id IN (SELECT value FROM json_each(?))" : ""} GROUP BY status`).all(org.id, since90, ...(scope ? [JSON.stringify(scope)] : [])) as { status: string; n: number }[];
    const ok = rem.find((r) => r.status === "succeeded")?.n ?? 0, failed = rem.find((r) => r.status === "failed")?.n ?? 0;
    const lastScan = assets.map((a) => a.lastScanAt).filter(Boolean).sort().pop() ?? null;
    const next = assets.filter((a) => a.monitor && a.kind !== "host" && a.lastScanAt).map((a) => Date.parse(a.lastScanAt!) + INTERVAL_MIN * 60_000).sort((a, b) => a - b)[0];
    const servers = assets.filter((a) => a.kind === "host");
    const orgWide = !ctx.scope;
    json(res, 200, {
      assets: {
        total: assets.length, monitored: assets.filter((a) => a.monitor).length,
        addedLast7Days: assets.filter((a) => Date.parse(a.createdAt) > Date.now() - 7 * DAY).length,
        health: counts, groups,
      },
      // The share of assessed assets with no open critical or high problem.
      posture: assessed.length ? { percent: Math.round((assessed.filter((a) => a.counts.critical + a.counts.high === 0).length / assessed.length) * 1000) / 10, of: assessed.length } : null,
      findings: { activeBySeverity: fm.activeBySeverity, active: fm.active, fixedLast30: fm.fixedLast30, meanDaysToFix: fm.meanDaysToFix, unassigned: fm.unassignedActive },
      incidents: { active: im.active, activeBySeverity: im.activeBySeverity, meanHoursToResolve: im.meanHoursToResolve, resolved90: im.resolved90, attacksBlocked24h: im.attacksBlocked24h },
      repairs: { succeeded: ok, failed, successPercent: ok + failed ? Math.round((ok / (ok + failed)) * 1000) / 10 : null },
      scans: { last: lastScan, nextScheduled: next ? new Date(next).toISOString() : null, intervalMin: INTERVAL_MIN },
      agents: { total: servers.length, reporting: servers.filter((a) => a.host?.lastReportAt && !a.host.silentSince).length, silent: servers.filter((a) => a.host?.silentSince).length },
      compliance: orgWide ? (Object.keys(FRAMEWORKS) as Framework[]).map((f) => { const e = evaluate(org.id, f); return { framework: f, name: FRAMEWORKS[f].name, total: e.controls.length, ...e.summary }; }) : null,
      ledger: orgWide && can(role, "ledger.read") ? { entries: ledgerCount(org.id), lastVerified: ledgerList({ orgId: org.id, action: "ledger.verified", limit: 1 })[0] ?? null } : null,
      feed: feed(ctx, ids),
      activity: store.events(org.id, 60).filter((e) => !ids || ids.has(e.assetId)).slice(0, 6).map((e) => ({ at: e.at, text: e.text, level: e.shield === "exposed" ? "warn" : e.type === "removed" || e.type === "protect-off" ? "info" : "success" })),
      limited: !!ctx.scope,
    });
    return true;
  }

  if (path === "/api/v1/search") {
    const q = String(url.searchParams.get("q") ?? "").trim().slice(0, 80);
    if (q.length < 2) { json(res, 200, { assets: [], findings: [], incidents: [] }); return true; }
    const needle = q.toLowerCase();
    const scope = assetScope(ctx);
    const assets = store.list(org.id).filter((a) => sees(ctx, a.id) && (a.name.toLowerCase().includes(needle) || a.target.toLowerCase().includes(needle))).slice(0, 6)
      .map((a) => ({ id: a.id, name: a.name, kind: a.kind, target: a.target, shield: a.shield }));
    const findings = findingList(org.id, { status: "all", q, limit: 6, assetIds: scope }).findings.map((f) => ({ id: f.id, title: f.title, severity: f.severity, status: f.status, assetName: f.assetName }));
    const incidents = incidentList(org.id, { status: "all", limit: 200, assetIds: scope }).incidents.filter((i) => i.diagnosis.title.toLowerCase().includes(needle) || i.assetName.toLowerCase().includes(needle)).slice(0, 6)
      .map((i) => ({ id: i.id, title: i.diagnosis.title, severity: i.severity, status: i.status, assetName: i.assetName }));
    json(res, 200, { assets, findings, incidents });
    return true;
  }
  return false;
}
