// Continuous monitoring. Live checks run every few seconds (live.ts); on top of that, every hour, re-scans every asset that has
// monitoring on, and raises an alert whenever its shield changes — when a new
// problem appears (the padlock opens) or when it is fixed (the padlock closes
// again). Alerts show in the dashboard and, if LUCENT_ALERT_WEBHOOK is set, are
// also POSTed to that URL (works with Slack, Discord or any webhook).

import { store, type Asset } from "./store.ts";
import { scanOptionsFor, isAdminUser } from "./access.ts";
import { entitlement, monitorActive, scanBlocked } from "./plans.ts";
import { record } from "./ledger.ts";
import { type Shield } from "../engine.ts";
import { assess } from "./assess.ts";
import { REPORT_EVERY_SEC } from "./routes/agents.ts";
import { onLiveAlert, startLive } from "./live.ts";

export const INTERVAL_MIN = Math.max(5, Number(process.env.LUCENT_SCAN_INTERVAL_MIN) || 60);
// How often to check which assets are due. Defaults to a minute.
const TICK_MS = Math.max(2000, Number(process.env.LUCENT_TICK_MS) || 60_000);
const WEBHOOK = (process.env.LUCENT_ALERT_WEBHOOK ?? "").trim();
const MAX_PER_TICK = 3;

const RANK: Record<Shield, number> = { secure: 0, at_risk: 1, exposed: 2, new: -1, scanning: -1 };

let running = false;

export function dueForScan(asset: Asset): boolean {
  if (!asset.monitor) return false;
  // Servers report through their agent; nothing to start from here.
  if (asset.kind === "host") return false;
  // Never without proof of ownership, and never before the owner's own authorised first scan.
  if (asset.kind === "web" && !asset.verified) return false;
  if (!asset.lastScanAt) return false;
  const age = Date.now() - Date.parse(asset.lastScanAt);
  return age >= INTERVAL_MIN * 60_000;
}

async function dispatch(message: string, extra: object): Promise<void> {
  if (!WEBHOOK) return;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    await fetch(WEBHOOK, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ text: message, content: message, ...extra }),
      signal: ctrl.signal,
    });
  } catch {
    /* alerts still land in the dashboard; a webhook failure is not fatal */
  } finally {
    clearTimeout(timer);
  }
}

export function summary(a: Asset): string {
  const c = a.counts, n = c.critical + c.high + c.medium + c.low;
  if (!n) return "no issues";
  return [c.critical && `${c.critical} critical`, c.high && `${c.high} high`, c.medium && `${c.medium} medium`, c.low && `${c.low} low`].filter(Boolean).join(", ");
}

// The webhook belongs to whoever runs this server, so only their own assets are sent to it.
function isAdminOwned(asset: Asset): boolean {
  return !!asset.ownerId && scanOptionsFor(asset.ownerId).admin === true;
}
const ownerIsAdmin = (a: Asset) => !!a.ownerId && isAdminUser(store.user(a.ownerId));

async function scanOne(asset: Asset, queued = false): Promise<void> {
  const beforeShield = asset.shield;
  const beforeHighCrit = asset.counts.critical + asset.counts.high;
  const exploitedIds = (fs: { exploited?: { cves: string[] } }[] | undefined) => new Set((fs ?? []).flatMap((f) => f.exploited?.cves ?? []));
  const beforeExploited = exploitedIds(asset.findings);

  if (!store.beginScan(asset.id)) return; // a manual scan is already running
  let updated;
  try {
    const result = await assess(asset);
    updated = store.saveScan(asset.id, result);
  } finally {
    store.endScan(asset.id);
  }
  if (!updated) return;
  if (updated.orgId) store.addEvent({ orgId: updated.orgId, assetId: updated.id, assetName: updated.name, type: "autoscan", shield: updated.shield, text: `${queued ? "First assessment" : "Monitoring check"} of ${updated.name}: ${summary(updated)}` });
  record({ action: "assessment.completed", orgId: updated.orgId, target: updated.target, detail: { asset: updated.id, trigger: queued ? "queued after Bash Cloud deployment" : "monitoring", counts: updated.counts, state: updated.shield } });

  const afterHighCrit = updated.counts.critical + updated.counts.high;
  const worse = RANK[updated.shield] > RANK[beforeShield] || afterHighCrit > beforeHighCrit;
  const recovered = updated.shield === "secure" && (beforeShield === "exposed" || beforeShield === "at_risk");

  // Don't alert on the very first scan (nothing to compare to).
  if (beforeShield === "new") return;

  // A flaw this asset already had has just been added to CISA's list of actively exploited flaws,
  // or a new actively exploited one appeared: say so at once, whatever else changed.
  const fresh = [...exploitedIds(updated.findings)].filter((c) => !beforeExploited.has(c));
  if (fresh.length) {
    const msg = `Lucent Shield: attackers are actively using ${fresh.slice(0, 3).join(", ")}${fresh.length > 3 ? ` and ${fresh.length - 3} more` : ""}, which affect${fresh.length === 1 ? "s" : ""} "${updated.name}". Fix this first.`;
    store.addAlert({ orgId: updated.orgId, assetId: updated.id, assetName: updated.name, type: "new-issues", message: msg });
    if (isAdminOwned(updated)) await dispatch(msg, { asset: updated.name, exploited: fresh });
  }

  if (worse) {
    const msg = `🔓 Lucent Shield: "${updated.name}" is now ${updated.shield.toUpperCase()}: ${updated.counts.critical} critical, ${updated.counts.high} high, ${updated.counts.medium} medium.`;
    store.addAlert({ orgId: updated.orgId, assetId: updated.id, assetName: updated.name, type: afterHighCrit > beforeHighCrit && RANK[updated.shield] === RANK[beforeShield] ? "new-issues" : "worsened", message: msg });
    if (isAdminOwned(updated)) await dispatch(msg, { asset: updated.name, shield: updated.shield });
  } else if (recovered) {
    const msg = `🔒 Lucent Shield: "${updated.name}" has no critical or high issues again.`;
    store.addAlert({ orgId: updated.orgId, assetId: updated.id, assetName: updated.name, type: "recovered", message: msg });
    if (isAdminOwned(updated)) await dispatch(msg, { asset: updated.name, shield: updated.shield });
  }
}

async function tick(): Promise<void> {
  if (running) return;
  running = true;
  try {
    // An organisation whose trial or plan ended without monitoring: pause it and say so. Results are kept.
    // An account the admin switched off: its monitoring pauses too.
    for (const a of store.list().filter((x) => x.monitor && x.orgId && x.ownerId && store.user(x.ownerId)?.disabled)) {
      store.setMonitor(a.id, false);
      record({ action: "monitoring.paused", orgId: a.orgId!, target: a.target, detail: { asset: a.id, reason: "owner account switched off by the admin" } });
    }
    for (const a of store.list().filter((x) => x.monitor && x.orgId)) {
      const org = store.org(a.orgId!);
      if (!org || monitorActive(entitlement(org, ownerIsAdmin(a)))) continue;
      store.setMonitor(a.id, false);
      store.addEvent({ orgId: org.id, assetId: a.id, assetName: a.name, type: "protect-off", text: `Monitoring of ${a.name} paused: the trial or plan ended. Your findings and reports are kept. Choose a plan to keep it monitored.` });
      record({ action: "monitoring.paused", orgId: org.id, target: a.target, detail: { asset: a.id, reason: "trial or plan ended" } });
    }
    // A server whose agent stopped reporting: say so once, until it reports again.
    const late = Date.now() - 3 * REPORT_EVERY_SEC * 1000;
    for (const a of store.list().filter((x) => x.kind === "host" && x.orgId && x.monitor && x.host?.lastReportAt && !x.host.silentSince && Date.parse(x.host.lastReportAt) < late)) {
      store.updateAsset(a.id, (x) => { x.host!.silentSince = new Date().toISOString(); });
      const msg = `The Lucent Shield agent on "${a.name}" has not reported since ${new Date(a.host!.lastReportAt!).toUTCString()}. The server may be down, or the agent stopped.`;
      store.addAlert({ orgId: a.orgId, assetId: a.id, assetName: a.name, type: "worsened", message: msg });
      store.addEvent({ orgId: a.orgId!, assetId: a.id, assetName: a.name, type: "autoscan", text: `The agent on ${a.name} stopped reporting` });
      record({ action: "agent.silent", orgId: a.orgId, target: a.target, detail: { asset: a.id, lastReportAt: a.host!.lastReportAt } });
      if (isAdminOwned(a)) await dispatch(msg, { asset: a.name, state: "agent-silent" });
    }
    // First assessments queued by Bash Cloud deployments run first.
    const queued = store.list().filter((a) => a.scanQueued && a.verified && a.authorized && a.orgId).slice(0, MAX_PER_TICK);
    for (const asset of queued) {
      const org = store.org(asset.orgId!)!;
      const ent = entitlement(org, ownerIsAdmin(asset));
      const over = scanBlocked(ent);
      if (over) {
        store.updateAsset(asset.id, (x) => { x.scanQueued = false; });
        store.addEvent({ orgId: org.id, assetId: asset.id, assetName: asset.name, type: "scan", text: `${asset.name} was not assessed: ${over}` });
        continue;
      }
      try {
        await scanOne(asset, true);
        if (ent.period !== "none") store.countScan(org.id, ent.period);
      } catch (err) {
        store.updateAsset(asset.id, (x) => { x.scanQueued = false; });
        console.error(`monitor: first assessment of ${asset.name} failed:`, err instanceof Error ? err.message : err);
      }
    }
    const due = store.list().filter(dueForScan).filter((a) => !a.scanQueued).slice(0, MAX_PER_TICK);
    for (const asset of due) {
      try {
        await scanOne(asset);
      } catch (err) {
        console.error(`monitor: scan of ${asset.name} failed:`, err instanceof Error ? err.message : err);
      }
    }
  } finally {
    running = false;
  }
}

export function startMonitor(): void {
  // Live alerts (between full scans) go to the same webhook as scan alerts.
  onLiveAlert(async (a, msg) => { if (isAdminOwned(a)) await dispatch(msg, { asset: a.name, live: true }); });
  startLive();
  const reset = store.resetUnverifiedScans();
  if (reset) console.log(`Monitor: cleared results of ${reset} website(s) scanned before ownership was proven.`);
  console.log(`Monitor: re-scanning watched assets every ${INTERVAL_MIN} min${WEBHOOK ? " (alerts also sent to the configured webhook)" : ""}.`);
  // Check on the tick which assets are due; the interval decides the rest.
  setInterval(() => void tick(), TICK_MS);
  // A first pass shortly after start, so new assets settle in.
  setTimeout(() => void tick(), Math.min(15_000, TICK_MS));
}
