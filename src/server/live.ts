// Live monitoring. A full scan runs every hour, but a monitored site is also watched
// all the time in between:
//   - every few seconds, one ordinary visit to the site: is it answering, is it
//     showing errors, did a security setting disappear?
//   - every minute: is any secret file (.env, .git, a database backup) suddenly
//     public, and is the certificate still valid?
//   - apps on Bash Cloud also report crashes, failed deployments and attacks the
//     moment they happen (see routes/integrations.ts).
// Each problem is placed on the map around the padlock (code, API, database or
// server) the moment it is seen, raises an alert, and clears itself when it is fixed.
//
// The checks are the same read-only requests a full scan makes, and only for
// websites whose owner proved ownership and turned monitoring on.

import { randomUUID } from "node:crypto";
import { store, type Asset, type LiveIssue } from "./store.ts";
import { liveKit as K, isBlockedHost } from "../scanners/web.ts";
import { record } from "./ledger.ts";
import { signal } from "./detective.ts";

export const LIVE_SEC = Math.max(5, Number(process.env.LUCENT_LIVE_SEC) || 10);
export const FILES_SEC = Math.max(30, Number(process.env.LUCENT_LIVE_FILES_SEC) || 60);
const PARALLEL = 8;
// A site must fail twice in a row before it is called down, so one lost packet is not an alarm.
const DOWN_AFTER = 2;
const SLOW_MS = 8000;

type Node = LiveIssue["node"];
interface Seen { checkedAt: string; ok: boolean; ms: number | null; status: number | null; fails: number; errors: number; slow: number; filesAt: number; busy: boolean; downSignalled: boolean }
const seen = new Map<string, Seen>();
let alertHook: (asset: Asset, message: string) => Promise<void> = async () => {};
/** monitor.ts passes its webhook sender here, so live alerts reach Slack or Discord too. */
export function onLiveAlert(fn: (asset: Asset, message: string) => Promise<void>): void { alertHook = fn; }

/** What the dashboard shows: when it was last checked, and how it answered. */
export function liveView(a: Asset): { checkedAt: string | null; ok: boolean | null; ms: number | null; every: number; issues: LiveIssue[] } | null {
  if (!a.monitor || a.kind !== "web") return a.live?.issues?.length ? { checkedAt: null, ok: null, ms: null, every: LIVE_SEC, issues: a.live.issues } : null;
  const s = seen.get(a.id);
  return { checkedAt: s?.checkedAt ?? null, ok: s ? s.ok : null, ms: s?.ms ?? null, every: LIVE_SEC, issues: a.live?.issues ?? [] };
}

export function watched(a: Asset): boolean {
  return a.monitor && a.kind === "web" && a.verified && !!a.lastScanAt && !!a.orgId && a.shield !== "scanning";
}

/** Where on the map an exposed file belongs. */
function nodeOfFile(path: string): Node {
  if (/\.sql$|wp-config/i.test(path)) return "db";
  if (/phpinfo|info\.php|server-(status|info)|actuator|elmah|\.log$/i.test(path)) return "server";
  return "code";
}

function issueKey(i: Pick<LiveIssue, "node" | "title">): string { return `${i.node}:${i.title}`; }

/**
 * Sets which problems from one source and kind are open now. New ones raise an
 * alert at once; ones that went away are recorded as fixed.
 */
async function reconcile(a: Asset, kind: string, now: Omit<LiveIssue, "id" | "since">[]): Promise<void> {
  const fresh = store.get(a.id);
  if (!fresh) return;
  const before = (fresh.live?.issues ?? []);
  const mine = before.filter((i) => (i as any).kind === kind);
  const others = before.filter((i) => (i as any).kind !== kind);
  const keep: LiveIssue[] = [];
  const added: LiveIssue[] = [];
  for (const n of now) {
    const old = mine.find((m) => issueKey(m) === issueKey(n));
    if (old) keep.push({ ...old, ...n, id: old.id, since: old.since });
    else { const x = { ...n, id: randomUUID(), since: new Date().toISOString(), kind } as LiveIssue; keep.push(x); added.push(x); }
  }
  const gone = mine.filter((m) => !now.some((n) => issueKey(n) === issueKey(m)));
  if (!added.length && !gone.length && JSON.stringify(mine) === JSON.stringify(keep)) return;
  store.updateAsset(a.id, (x) => { x.live = { ...(x.live ?? { issues: [] }), issues: [...others, ...keep] }; });
  for (const i of added) {
    const msg = `${i.level === "red" ? "🔴" : "🟠"} Lucent Shield: ${a.name}: ${i.title}.${i.where ? ` Where: ${i.where}` : ""}`;
    store.addAlert({ orgId: a.orgId, assetId: a.id, assetName: a.name, type: i.level === "red" ? "worsened" : "new-issues", message: msg });
    store.addEvent({ orgId: a.orgId!, assetId: a.id, assetName: a.name, type: "autoscan", shield: a.shield, text: `Live: ${i.title} on ${a.name}` });
    record({ action: "live.issue", orgId: a.orgId, target: a.target, detail: { asset: a.id, node: i.node, title: i.title, level: i.level, source: i.source } });
    await alertHook(a, msg).catch(() => {});
  }
  for (const i of gone) {
    store.addEvent({ orgId: a.orgId!, assetId: a.id, assetName: a.name, type: "autoscan", shield: a.shield, text: `Live: fixed on ${a.name}: ${i.title}` });
    record({ action: "live.cleared", orgId: a.orgId, target: a.target, detail: { asset: a.id, node: i.node, title: i.title } });
    if (i.level === "red") await alertHook(a, `🟢 Lucent Shield: ${a.name}: fixed: ${i.title}.`).catch(() => {});
  }
}

/** One quick visit: is it up, is it erroring, did a security header disappear? */
async function quick(a: Asset, s: Seen): Promise<void> {
  let url: URL;
  try { url = new URL(a.target); } catch { return; }
  if (await isBlockedHost(url.hostname)) return;
  const t0 = Date.now();
  const { res, final } = await K.getFollowing(url);
  const ms = Date.now() - t0;
  s.checkedAt = new Date().toISOString();
  s.ms = res ? ms : null;
  s.status = res?.status ?? null;
  const issues: Omit<LiveIssue, "id" | "since">[] = [];
  if (!res) {
    s.fails++; s.ok = false;
    if (s.fails >= DOWN_AFTER) issues.push({ node: "server", level: "red", source: "live", title: "The site is not answering", where: a.target,
      detail: `${a.target} did not answer the last ${s.fails} checks (every ${LIVE_SEC} seconds). Visitors cannot reach it.`,
      fix: "Check that the server or app is running and that the domain still points to it. On Bash Cloud, open the app and look at its logs and last deployment." });
    if (s.fails >= DOWN_AFTER && !s.downSignalled) {
      s.downSignalled = true;
      signal({ orgId: a.orgId!, asset: a, source: "scan", type: "scan.unreachable", data: { url: a.target, checks: s.fails } });
    }
  } else {
    res.body?.cancel().catch(() => {});
    s.fails = 0; s.downSignalled = false;
    s.errors = res.status >= 500 ? s.errors + 1 : 0;
    s.slow = ms > SLOW_MS ? s.slow + 1 : 0;
    s.ok = res.status < 500;
    if (s.errors >= DOWN_AFTER) issues.push({ node: "server", level: "red", source: "live", title: `The site is showing errors (HTTP ${res.status})`, where: final.href,
      detail: `Visitors get an error page (${res.status}) instead of the site.`,
      fix: "Something on the server is failing: look at the app's error log for the last few minutes. A recent deployment or a database that stopped are the usual causes." });
    if (s.slow >= 3) issues.push({ node: "server", level: "amber", source: "live", title: "The site is very slow", where: final.href,
      detail: `It took ${(ms / 1000).toFixed(1)} seconds to answer, three checks in a row.`,
      fix: "Check the server's memory and CPU, and whether one page or database query is stuck. A flood of visits can also cause this." });
    // Security settings: compare with what the site sent before.
    if (res.status < 400) {
      const https = final.protocol === "https:";
      const present = K.HEADER_RULES.filter((r) => (!r.httpsOnly || https) && res.headers.get(r.header)).map((r) => r.header);
      const base = store.get(a.id)?.live?.headers;
      if (!base) store.updateAsset(a.id, (x) => { x.live = { issues: x.live?.issues ?? [], headers: present }; });
      else {
        for (const h of base.filter((h) => !present.includes(h))) {
          const rule = K.HEADER_RULES.find((r) => r.header === h)!;
          issues.push({ node: "api", level: "red", source: "live", title: `A security setting was removed (${h})`, where: final.href,
            detail: `The site used to send ${h}, and now it does not. ${rule.detail}`, fix: rule.remediation });
        }
        // A header added since: the new state is the one to protect.
        if (present.some((h) => !base.includes(h))) store.updateAsset(a.id, (x) => { x.live = { issues: x.live?.issues ?? [], headers: [...new Set([...base, ...present])] }; });
      }
    }
  }
  await reconcile(a, "quick", issues);
}

/** Every minute: secret files and the certificate. */
async function files(a: Asset): Promise<void> {
  let url: URL;
  try { url = new URL(a.target); } catch { return; }
  if (await isBlockedHost(url.hostname)) return;
  const issues: Omit<LiveIssue, "id" | "since">[] = [];
  // Sites behind the shield on Bash Cloud already refuse every secret file, and asking for
  // them would count as an attack there, so only sites hosted elsewhere are checked.
  if (!a.shielded && a.provider !== "bashcloud") {
    const probes = K.PROBES.filter((p) => p.severity === "critical" || p.severity === "high");
    let i = 0;
    await Promise.all(Array.from({ length: 3 }, async () => {
      while (i < probes.length) {
        const p = probes[i++];
        const at = new URL(p.path, url).href;
        const res = await K.get(at);
        if (!res || res.status !== 200) { res?.body?.cancel().catch(() => {}); continue; }
        const body = await K.readCapped(res, 65_536);
        if (!p.needle.test(body)) continue;
        issues.push({ node: nodeOfFile(p.path), level: "red", source: "live", title: p.title, where: at,
          detail: `${p.detail ?? "Anyone can download this file. It typically holds passwords, keys or source code."} It was not public before; it is now.`,
          fix: `Remove ${p.path} from the website (or block it in the web server), then change every password or key it contained, because someone may already have it.` });
      }
    }));
  }
  if (url.protocol === "https:") {
    const t = await K.tlsInfo(url.hostname, Number(url.port) || 443);
    if (t && !t.authorized && t.error) issues.push({ node: "server", level: "red", source: "live", title: "The HTTPS certificate is not valid", where: url.origin,
      detail: `Browsers warn visitors away: ${K.certProblem(t.error)}.`, fix: "Renew or reissue the certificate for this exact domain (Let's Encrypt is free), and include the full chain." });
    else if (t?.validTo) {
      const days = Math.floor((t.validTo.getTime() - Date.now()) / 86_400_000);
      if (days <= 7) issues.push({ node: "server", level: "amber", source: "live", title: `The HTTPS certificate expires in ${Math.max(0, days)} day${days === 1 ? "" : "s"}`, where: url.origin,
        detail: `It is valid until ${t.validTo.toUTCString()}. After that, browsers will block the site.`, fix: "Renew it now, and turn on automatic renewal." });
    }
  }
  await reconcile(a, "files", issues);
}

/** Bash Cloud told us something happened at one of its apps: show it on the map at once. */
export async function fromBashCloud(a: Asset, type: string, data: any): Promise<void> {
  const d = data ?? {};
  if (type === "deploy.succeeded") { await reconcile(a, "bc-deploy", []); await reconcile(a, "bc-crash", []); return; }
  if (type === "deploy.failed") return reconcile(a, "bc-deploy", [{ node: "code", level: "red", source: "bashcloud", title: "The last deployment failed", where: a.deployment?.url ?? a.target,
    detail: `The new version did not go live${d.commit ? ` (commit ${String(d.commit).slice(0, 7)})` : ""}. The previous version keeps running.${d.error ? ` Error: ${String(d.error).slice(0, 300)}` : ""}`,
    fix: "Open the deployment log on Bash Cloud: a code error, a missing environment variable or a missing package are the usual causes. Fix it and push again." }]);
  if (type === "app.crashed" || type === "app.restarted") return reconcile(a, "bc-crash", [{ node: "server", level: type === "app.crashed" ? "red" : "amber", source: "bashcloud",
    title: type === "app.crashed" ? "The app crashed on Bash Cloud" : "The app keeps restarting", where: a.deployment?.url ?? a.target,
    detail: d.error ? `Bash Cloud reported: ${String(d.error).slice(0, 300)}` : "Bash Cloud reported it stopped unexpectedly.",
    fix: "Open the app's logs on Bash Cloud for the last error before it stopped. Running out of memory, a missing variable or a database that cannot be reached are the usual causes." }]);
  if (type === "shield.attacks") {
    const passed = Number(d.passed ?? 0), blocked = Number(d.blocked ?? 0), top = Object.entries(d.byKind ?? {}).sort((x: any, y: any) => y[1] - x[1])[0]?.[0];
    const until = new Date(Date.now() + 5 * 60_000).toISOString();
    const list: Omit<LiveIssue, "id" | "since">[] = [];
    if (passed > 0) list.push({ node: "api", level: "red", source: "bashcloud", until, title: `${passed} attack${passed === 1 ? "" : "s"} reached the app`, where: a.deployment?.url ?? a.target,
      detail: `The shield is in watch mode, so it recorded these attacks but let them through${top ? ` (mostly ${top})` : ""}.`, fix: "Switch the shield to Block in the app's Shield tab on Bash Cloud, then check the app's logs for anything the attacks changed." });
    if (blocked > 0) list.push({ node: "api", level: "amber", source: "bashcloud", until, title: `${blocked} attack${blocked === 1 ? "" : "s"} blocked just now`, where: a.deployment?.url ?? a.target,
      detail: `The shield stopped them before they reached the app${top ? ` (mostly ${top})` : ""}. Repeat attackers are banned automatically.`, fix: "Nothing to do: they were blocked. See who tried in the Shield tab on Bash Cloud." });
    return reconcile(a, "bc-attacks", list);
  }
}

/** The guard in an app hosted elsewhere blocked (or locked out) an attacker: show it on the map. */
export async function fromGuard(a: Asset, e: { locked: boolean; rule: string; path: string }): Promise<void> {
  const until = new Date(Date.now() + 5 * 60_000).toISOString();
  const issues = ((store.get(a.id)?.live?.issues ?? []) as any[]).filter((i) => i.kind === "guard-attacks" && (!i.until || Date.parse(i.until) > Date.now()));
  const prev = issues.find((i) => i.level === "amber");
  const count = (prev ? Number(prev.count ?? 0) : 0) + 1;
  const list: (Omit<LiveIssue, "id" | "since"> & { count?: number })[] = [{ node: "api", level: "amber", source: "live", until, title: "Attacks blocked just now", where: a.target, count,
    detail: `Lucent Shield Guard in your app stopped ${count} attack${count === 1 ? "" : "s"} in the last few minutes, before ${count === 1 ? "it" : "they"} reached your code (latest: ${e.rule || "an attack"}${e.path ? ` on ${e.path}` : ""}). Attackers get two warnings, then are locked out.`,
    fix: "Nothing to do: they were blocked. See who tried on the asset's Guard panel." }];
  if (e.locked || issues.some((i) => i.level === "red")) list.push({ node: "api", level: "red", source: "live", until, title: "An attacker was locked out", where: a.target,
    detail: "Someone attacked again after two warnings, so their browser, session and phone on its network are locked out of your app.", fix: "Nothing to do. If your app passes an onLock hook to the guard, their account was switched off too. You can lift a lock-out on the Guard panel." });
  await reconcile(a, "guard-attacks", list);
}

/** Attack notes fade after five minutes without new attacks. */
async function expire(a: Asset): Promise<void> {
  const old = (a.live?.issues ?? []).filter((i) => i.until && Date.parse(i.until) < Date.now());
  if (!old.length) return;
  for (const kind of ["bc-attacks", "guard-attacks"]) if (old.some((i: any) => i.kind === kind)) await reconcile(a, kind, (a.live!.issues as any[]).filter((i) => i.kind === kind && !old.includes(i)));
}

async function checkOne(a: Asset, force = false): Promise<void> {
  let s = seen.get(a.id);
  if (!s) { s = { checkedAt: "", ok: true, ms: null, status: null, fails: 0, errors: 0, slow: 0, filesAt: 0, busy: false, downSignalled: false }; seen.set(a.id, s); }
  if (s.busy) return;
  s.busy = true;
  try {
    await quick(a, s);
    if (force || Date.now() - s.filesAt >= FILES_SEC * 1000) { s.filesAt = Date.now(); await files(a); }
  } catch (err) {
    console.error(`live: ${a.name}:`, err instanceof Error ? err.message : err);
  } finally { s.busy = false; }
}

let tickRunning = false;
async function tick(forceFiles = false): Promise<void> {
  if (tickRunning) return;
  tickRunning = true;
  try {
    const all = store.list();
    for (const a of all) if (a.live?.issues?.some((i) => i.until)) await expire(a);
    // Monitoring turned off: forget the live problems, they are no longer being checked.
    for (const a of all.filter((x) => !x.monitor && x.live?.issues?.some((i) => i.source === "live"))) {
      store.updateAsset(a.id, (x) => { x.live = { issues: (x.live?.issues ?? []).filter((i) => i.source !== "live") }; });
      seen.delete(a.id);
    }
    const due = all.filter(watched);
    let i = 0;
    await Promise.all(Array.from({ length: Math.min(PARALLEL, due.length) }, async () => { while (i < due.length) await checkOne(due[i++], forceFiles); }));
  } finally { tickRunning = false; }
}

export function startLive(): void {
  console.log(`Live monitoring: a quick check every ${LIVE_SEC} s, secret files and certificates every ${FILES_SEC} s.`);
  setInterval(() => void tick(), LIVE_SEC * 1000);
  setTimeout(() => void tick(), 3000);
}

/** For tests: run one round now (forceFiles: check secret files too, whatever the interval). */
export const liveTick = (forceFiles = false) => tick(forceFiles);
