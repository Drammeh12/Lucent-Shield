/**
 * Detective: groups signals into incidents and explains them.
 *
 * Signals come from Bash Cloud (deployments, failed deployments, crashes,
 * restarts, attacks seen by its shield) and from Lucent Shield's own
 * assessments (new serious findings, a site that stopped answering). Every
 * signal is kept. Fixed, readable rules decide when signals become an
 * incident; there is no AI in this version, and nothing is ever classified as
 * a confirmed security incident automatically: only an owner or admin can do
 * that, with a reason.
 *
 * Every incident carries: the evidence (with the signals behind it), a
 * confidence, the probable cause, other possible explanations, next steps, and
 * whether a person needs to look. Related signals within a few hours join the
 * same open incident instead of creating new ones.
 *
 * Telemetry is untrusted input: every field is clipped and counted, never
 * executed or rendered as HTML.
 */
import { randomUUID } from "node:crypto";
import { db, tx } from "./db.ts";
import type { Asset } from "./store.ts";

export type Classification = "normal_load" | "application_defect" | "configuration_mistake" | "infrastructure_failure" | "suspicious_activity" | "confirmed_incident" | "inconclusive";
export type IncidentStatus = "open" | "investigating" | "resolved";
type Sev = "critical" | "high" | "medium" | "low";

export const CLASS_TEXT: Record<Classification, string> = {
  normal_load: "Normal load change",
  application_defect: "Application defect",
  configuration_mistake: "Configuration mistake",
  infrastructure_failure: "Infrastructure failure",
  suspicious_activity: "Suspicious activity",
  confirmed_incident: "Confirmed security incident",
  inconclusive: "Not clear yet",
};

export interface Diagnosis {
  title: string;
  summary: string;
  evidence: { text: string; signals: string[] }[];
  confidence: { level: "low" | "medium" | "high"; why: string };
  probableCause: string;
  alternatives: string[];
  nextSteps: string[];
  humanReview: { needed: boolean; why: string };
  method: "rules";
  /** Counters the rules keep up to date while signals join. */
  totals?: Record<string, number>;
}

export interface Incident {
  id: string; orgId: string; assetId: string | null; assetName: string; rule: string;
  classification: Classification; severity: Sev; status: IncidentStatus;
  openedAt: string; updatedAt: string; resolvedAt: string | null; signals: number;
  diagnosis: Diagnosis; resolution?: string;
}

/* ---------------- signals ---------------- */

const clip = (v: unknown, n = 200) => String(v ?? "").replace(/[\u0000-\u001f]/g, " ").slice(0, n);
const num = (v: unknown) => (Number.isFinite(Number(v)) && Number(v) >= 0 ? Math.min(Math.floor(Number(v)), 1e9) : 0);

/** Keeps only the fields each kind of signal may carry, at safe sizes. */
function clean(type: string, d: any): Record<string, unknown> {
  d = d && typeof d === "object" ? d : {};
  if (type === "shield.attacks") {
    const obj = (o: any, max = 20) => Object.fromEntries(Object.entries(o && typeof o === "object" ? o : {}).slice(0, max).map(([k, v]) => [clip(k, 80), num(v)]));
    return {
      total: num(d.total), blocked: num(d.blocked), mode: clip(d.mode, 10), from: clip(d.from, 40), to: clip(d.to, 40),
      byKind: obj(d.byKind, 5), byRule: obj(d.byRule),
      sources: (Array.isArray(d.sources) ? d.sources : []).slice(0, 10).map((x: any) => ({ ip: clip(x?.ip, 64), count: num(x?.count) })),
      samples: (Array.isArray(d.samples) ? d.samples : []).slice(0, 10).map((x: any) => ({ at: clip(x?.at, 40), ip: clip(x?.ip, 64), rule: clip(x?.rule, 120), method: clip(x?.method, 10), path: clip(x?.path, 160), blocked: !!x?.blocked })),
    };
  }
  if (type === "sdk.events") {
    const kinds = ["loginFailed", "loginSucceeded", "accessDenied", "error"];
    return {
      from: clip(d.from, 40), to: clip(d.to, 40), sdk: clip(d.sdk, 30),
      counts: Object.fromEntries(kinds.map((k) => [k, num(d.counts?.[k])])),
      users: num(d.users),
      sources: (Array.isArray(d.sources) ? d.sources : []).slice(0, 10).map((x: any) => ({ ip: clip(x?.ip, 64), loginFailed: num(x?.loginFailed), loginSucceeded: num(x?.loginSucceeded), accessDenied: num(x?.accessDenied), users: num(x?.users) })),
      errors: (Array.isArray(d.errors) ? d.errors : []).slice(0, 5).map((x: any) => ({ name: clip(x?.name, 60), message: clip(x?.message, 160), count: num(x?.count), path: clip(x?.path, 160) })),
      samples: (Array.isArray(d.samples) ? d.samples : []).slice(0, 10).map((x: any) => ({ at: clip(x?.at, 40), kind: clip(x?.kind, 20), ip: clip(x?.ip, 64), path: clip(x?.path, 160), status: num(x?.status) })),
    };
  }
  if (type.startsWith("deploy.") || type.startsWith("app.")) return { commit: clip(d.commit, 64), error: clip(d.error, 400), deployedAt: clip(d.deployedAt, 40) };
  if (type === "scan.new_serious") return { opened: (Array.isArray(d.opened) ? d.opened : []).slice(0, 20).map((f: any) => ({ id: clip(f?.id, 40), title: clip(f?.title, 200), severity: clip(f?.severity, 10), rule: clip(f?.rule, 80) })) };
  return { reason: clip(d.reason, 300) };
}

export interface Signal { id: string; orgId: string; assetId: string | null; at: string; source: "bashcloud" | "scan" | "sdk"; type: string; data: any; incidentId: string | null }

/** Stores a signal and runs the rules on it. Returns the incident it opened or joined, if any. */
export function signal(input: { orgId: string; asset: Asset | null; source: Signal["source"]; type: string; data?: unknown; at?: string }): Incident | null {
  const s: Signal = { id: randomUUID(), orgId: input.orgId, assetId: input.asset?.id ?? null, at: input.at ?? new Date().toISOString(), source: input.source, type: clip(input.type, 40), data: clean(input.type, input.data), incidentId: null };
  db.prepare("INSERT INTO signals (id, org_id, asset_id, at, source, type, doc) VALUES (?, ?, ?, ?, ?, ?, ?)").run(s.id, s.orgId, s.assetId, s.at, s.source, s.type, JSON.stringify(s.data));
  const inc = correlate(s, input.asset);
  if (inc) for (const hook of incidentHooks) { try { hook(inc); } catch (err) { console.error("incident hook:", err instanceof Error ? err.message : err); } }
  return inc;
}

/** Called with every incident a signal opens or joins (Self-Healer listens here). */
export const incidentHooks: ((inc: Incident) => void)[] = [];

function recent(assetId: string, types: string[], sinceMs: number, before: string): Signal[] {
  const since = new Date(Date.parse(before) - sinceMs).toISOString();
  return (db.prepare(`SELECT * FROM signals WHERE asset_id = ? AND type IN (${types.map(() => "?").join(",")}) AND at >= ? AND at <= ? ORDER BY at DESC`).all(assetId, ...types, since, before) as any[])
    .map((r) => ({ id: r.id, orgId: r.org_id, assetId: r.asset_id, at: r.at, source: r.source, type: r.type, data: JSON.parse(r.doc), incidentId: r.incident_id }));
}

/* ---------------- incidents ---------------- */

const SEV_ORDER: Sev[] = ["low", "medium", "high", "critical"];
const worst = (a: Sev, b: Sev): Sev => (SEV_ORDER.indexOf(a) >= SEV_ORDER.indexOf(b) ? a : b);
const JOIN_WINDOW_MS = 6 * 3_600_000;

function openIncident(orgId: string, assetId: string | null, rule: string): any {
  if (!assetId) return undefined;
  return db.prepare("SELECT * FROM incidents WHERE org_id = ? AND asset_id = ? AND rule = ? AND status != 'resolved' AND updated_at >= ? ORDER BY updated_at DESC LIMIT 1").get(orgId, assetId, rule, new Date(Date.now() - JOIN_WINDOW_MS).toISOString());
}
function addEvent(incidentId: string, kind: string, text: string, actorEmail: string | null = null, at = new Date().toISOString()): void {
  db.prepare("INSERT INTO incident_events (incident_id, at, actor_email, kind, text) VALUES (?, ?, ?, ?, ?)").run(incidentId, at, actorEmail, kind, text.slice(0, 1000));
}
function attach(signalId: string, incidentId: string): void {
  db.prepare("UPDATE signals SET incident_id = ? WHERE id = ?").run(incidentId, signalId);
}

/** Opens a new incident, or joins the open one for the same asset and rule. */
function upsert(s: Signal, rule: string, cls: Classification, sev: Sev, build: (prev: Diagnosis | null) => Diagnosis, joinText: string): Incident {
  return tx(() => {
    const cur = openIncident(s.orgId, s.assetId, rule);
    if (cur) {
      const prev = JSON.parse(cur.doc) as Diagnosis;
      const d = build(prev);
      const severity = worst(cur.severity, sev);
      // A person's classification is never overwritten by the rules.
      const doc = JSON.parse(cur.doc);
      const keepClass = !!doc._humanClass;
      db.prepare("UPDATE incidents SET updated_at = ?, severity = ?, classification = ?, doc = ? WHERE id = ?").run(s.at, severity, keepClass ? cur.classification : cls, JSON.stringify({ ...d, _humanClass: doc._humanClass, _resolution: doc._resolution }), cur.id);
      attach(s.id, cur.id);
      addEvent(cur.id, "signal", joinText, null, s.at);
      if (SEV_ORDER.indexOf(severity) > SEV_ORDER.indexOf(cur.severity)) addEvent(cur.id, "escalated", `Severity raised to ${severity}.`, null, s.at);
      return get(s.orgId, cur.id)!;
    }
    const id = randomUUID();
    const d = build(null);
    db.prepare("INSERT INTO incidents (id, org_id, asset_id, rule, classification, severity, status, opened_at, updated_at, doc) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)").run(id, s.orgId, s.assetId, rule, cls, sev, s.at, s.at, JSON.stringify(d));
    attach(s.id, id);
    addEvent(id, "opened", `Opened: ${d.title}.`, null, s.at);
    // The bell shows new incidents.
    const alertId = randomUUID();
    db.prepare("INSERT INTO alerts (id, org_id, asset_id, at, read, doc) VALUES (?, ?, ?, ?, 0, ?)").run(alertId, s.orgId, s.assetId ?? "", s.at, JSON.stringify({ id: alertId, orgId: s.orgId, assetId: s.assetId ?? "", assetName: "", type: "incident", message: `New incident (${sev}): ${d.title}`, at: s.at, read: false }));
    return get(s.orgId, id)!;
  });
}

/* ---------------- the rules ---------------- */

/** Attack families Bash Cloud's shield names, and the weaknesses in code or sites they would exploit. */
const FAMILIES: { key: string; label: string; attack: RegExp; weakness: RegExp }[] = [
  { key: "sql", label: "SQL injection", attack: /sql injection/i, weakness: /sql-injection|nosql/ },
  { key: "xss", label: "script injection", attack: /script injection/i, weakness: /\.xss|ssti|autoescape/ },
  { key: "path", label: "path traversal", attack: /path traversal|reading system files/i, weakness: /path-traversal|file-inclusion/ },
  { key: "cmd", label: "command injection", attack: /command injection/i, weakness: /command-injection|os-system|subprocess-shell|spawn-shell|\.eval/ },
  { key: "log4shell", label: "Log4Shell", attack: /log4shell|jndi/i, weakness: /dependency\.known-vuln/ },
  { key: "secret", label: "secret-file probing", attack: /secret or hidden file|database dump|private key/i, weakness: /secret\.|exposed/ },
];

/** Open findings on the app itself, or on its repository when Lucent Shield knows it, that an attack family could exploit. */
function matchingWeaknesses(asset: Asset, families: string[]): { id: string; title: string; asset: string }[] {
  const norm = (u: string) => u.toLowerCase().replace(/\.git$/, "").replace(/\/+$/, "");
  const ids = [asset.id];
  if (asset.deployment?.repo) {
    for (const r of db.prepare("SELECT id, doc FROM assets WHERE org_id = ?").all(asset.orgId) as any[]) {
      const t = JSON.parse(r.doc).target as string;
      if (norm(t) === norm(asset.deployment.repo)) ids.push(r.id);
    }
  }
  const rows = db.prepare(`SELECT f.id, f.rule, json_extract(f.doc, '$.title') AS title, json_extract(a.doc, '$.name') AS asset FROM findings f JOIN assets a ON a.id = f.asset_id WHERE f.asset_id IN (${ids.map(() => "?").join(",")}) AND f.status IN ('open','in_progress')`).all(...ids) as any[];
  const res = FAMILIES.filter((f) => families.includes(f.key)).map((f) => f.weakness);
  return rows.filter((r) => res.some((re) => re.test(r.rule))).map((r) => ({ id: r.id, title: r.title, asset: r.asset }));
}

/** When attacks seen by the shield are worth a person's attention. Below it, the internet's usual background probing. */
export const ATTACK_THRESHOLD = { blocked: 25, perSource: 5 };

function attacks(s: Signal, asset: Asset): Incident | null {
  const d = s.data;
  const notBlocked = Math.max(0, d.total - d.blocked);
  const logins = d.byKind?.["login-limit"] ?? 0;
  const top = [...(d.sources ?? [])].sort((a: any, b: any) => b.count - a.count)[0];
  const families = FAMILIES.filter((f) => Object.keys(d.byRule ?? {}).some((r) => f.attack.test(r))).map((f) => f.key);
  const weak = matchingWeaknesses(asset, families);
  const trigger = notBlocked > 0 || d.blocked >= ATTACK_THRESHOLD.blocked || (top && top.count >= ATTACK_THRESHOLD.perSource) || logins > 0 || weak.length > 0;
  if (!trigger) return null;
  const sev: Sev = notBlocked > 0 || weak.length ? "high" : "medium";
  const famText = FAMILIES.filter((f) => families.includes(f.key)).map((f) => f.label).join(", ") || "attack patterns";
  return upsert(s, "attacks", "suspicious_activity", sev, (prev) => {
    const t = { total: (prev?.totals?.total ?? 0) + d.total, blocked: (prev?.totals?.blocked ?? 0) + d.blocked, reached: (prev?.totals?.reached ?? 0) + notBlocked, logins: (prev?.totals?.logins ?? 0) + logins };
    const evidence = [...(prev?.evidence ?? [])];
    evidence.push({ text: `${d.total} attack ${d.total === 1 ? "request" : "requests"} between ${d.from.slice(11, 16)} and ${d.to.slice(11, 16)} UTC (${famText}); ${d.blocked} blocked${notBlocked ? `, ${notBlocked} let through because the shield is in watch mode` : ""}.${top ? ` Busiest source: ${top.ip} (${top.count}).` : ""}`, signals: [s.id] });
    if (weak.length && !(prev?.evidence ?? []).some((e) => e.text.startsWith("Open weakness"))) evidence.push({ text: `Open weakness the attacks could exploit: ${weak.slice(0, 3).map((w) => `"${w.title}" (${w.asset})`).join("; ")}.`, signals: [] });
    return {
      title: t.reached ? `Attacks reached ${asset.name}` : weak.length ? `Attacks aimed at a known weakness of ${asset.name}` : t.logins && !families.length ? `Password guessing against ${asset.name}` : `Repeated attacks on ${asset.name}`,
      summary: `Lucent Shield on Bash Cloud saw ${t.total} attack requests against ${asset.name}; ${t.blocked} were blocked${t.reached ? ` and ${t.reached} reached the app` : ""}.${t.logins ? ` ${t.logins} were stopped as password guessing.` : ""}`,
      evidence,
      confidence: { level: "high", why: "The requests matched known attack patterns at Bash Cloud's shield. Whether any of them succeeded cannot be told from the requests alone." },
      probableCause: weak.length ? "Someone is probing the app for the kind of weakness Lucent Shield already found in it." : "Automated scanners or a person probing the app for common weaknesses.",
      alternatives: ["Ordinary internet background scanning that every public site receives.", "Your own security testing, if someone on your team is running a scanner."],
      nextSteps: [
        ...(t.reached ? ["Switch the app's shield from watch to block in Bash Cloud (Lucent Shield tab)."] : []),
        ...(weak.length ? ["Fix the open findings listed in the evidence first: they are what these attacks look for."] : []),
        "Check the app's logs around these times for errors or unusual data access.",
        ...(top && top.count >= ATTACK_THRESHOLD.perSource ? [`Consider blocking ${top.ip} at your firewall if it continues.`] : []),
      ],
      humanReview: { needed: t.reached > 0 || weak.length > 0, why: t.reached ? "Attack requests reached the app; only a person can check whether they did harm." : weak.length ? "The attacks match a weakness that is still open." : "Blocked attacks; review when convenient." },
      method: "rules",
      totals: t,
    };
  }, `${d.total} more attack requests (${d.blocked} blocked).`);
}

function availability(s: Signal, asset: Asset): Incident | null {
  const lastDeploy = recent(asset.id, ["deploy.succeeded"], 60 * 60_000, s.at)[0];
  const restarts = recent(asset.id, ["app.restarted"], 60 * 60_000, s.at);
  const attacksBefore = recent(asset.id, ["shield.attacks"], 30 * 60_000, s.at).reduce((n, x) => n + (x.data.total ?? 0), 0);
  if (s.type === "app.restarted" && restarts.length < 3) return null;
  const mins = lastDeploy ? Math.max(1, Math.round((Date.parse(s.at) - Date.parse(lastDeploy.at)) / 60_000)) : null;
  const what = s.type === "deploy.failed" ? "deployment failed" : s.type === "app.crashed" ? "crashed and was stopped" : s.type === "scan.unreachable" ? "stopped answering" : `restarted ${restarts.length} times in an hour`;
  const afterDeploy = !!lastDeploy && s.type !== "deploy.failed";
  // An error that says a connection failed points at something the app depends on, deployment or not.
  const dependency = /ECONNREFUSED|ENOTFOUND|ETIMEDOUT|EAI_AGAIN|connection refused|could not connect|getaddrinfo/i.test(String(s.data.error ?? ""));
  const cls: Classification = s.type === "deploy.failed" || afterDeploy ? "application_defect" : s.type === "scan.unreachable" ? "infrastructure_failure" : "inconclusive";
  const sev: Sev = s.type === "deploy.failed" ? "medium" : "high";
  return upsert(s, "availability", cls, sev, (prev) => {
    const evidence = [...(prev?.evidence ?? [])];
    evidence.push({ text: `${asset.name} ${what}${s.data.error ? `: "${s.data.error}"` : s.data.reason ? `: ${s.data.reason}` : ""}.`, signals: [s.id] });
    if (afterDeploy && lastDeploy) evidence.push({ text: `This came ${mins} ${mins === 1 ? "minute" : "minutes"} after version ${String(lastDeploy.data.commit || "").slice(0, 7) || "(unknown)"} was deployed.`, signals: [lastDeploy.id] });
    if (attacksBefore) evidence.push({ text: `${attacksBefore} attack requests were seen in the 30 minutes before.`, signals: [] });
    return {
      title: s.type === "deploy.failed" ? `A deployment of ${asset.name} failed` : afterDeploy ? `${asset.name} failed after a deployment` : `${asset.name} is having trouble staying up`,
      summary: s.type === "deploy.failed" ? `The new version of ${asset.name} did not go live. On Bash Cloud the previous version keeps running.` : `${asset.name} ${what}${afterDeploy ? ` shortly after a new version went live` : ""}.`,
      evidence,
      confidence: dependency ? { level: "medium", why: "The error message reports a failed connection to another service." } : afterDeploy ? { level: "high", why: "The failure followed the deployment closely, the usual sign of a problem in the new version." } : { level: "low", why: "No change was seen before the failure, so the cause is not visible from here." },
      probableCause: dependency ? `It could not reach a service it depends on, such as its database${afterDeploy ? ". The new version may point to the wrong address, or that service is down" : ""}.` : s.type === "deploy.failed" ? "The build or start command failed: a code error, a missing variable or a dependency problem." : afterDeploy ? "A defect or a missing setting in the version just deployed." : s.type === "scan.unreachable" ? "The app or its host is down, or the address no longer points to it." : "Not clear yet.",
      alternatives: [
        ...(afterDeploy || s.type === "deploy.failed" ? ["An environment variable the new version needs is missing."] : ["The app ran out of memory or disk."]),
        "A service it depends on (database, payment provider, outside API) is down.",
        ...(attacksBefore ? ["Heavy attack traffic overloaded it."] : ["A sudden rise in real traffic."]),
      ],
      nextSteps: [
        ...(afterDeploy ? ["Roll back to the previous deployment in Bash Cloud (Deployments tab) to restore service while you investigate."] : []),
        ...(dependency ? ["Check that the database or service in the error is running, and that the app's address variables (for example DATABASE_URL) are right."] : []),
        "Read the deployment and runtime logs in Bash Cloud; Log Doctor explains common failures.",
        ...(s.type === "scan.unreachable" ? ["Open the address yourself to confirm, and check the domain's DNS records."] : []),
      ],
      humanReview: { needed: true, why: "Service is affected; a person should confirm the cause and decide on a rollback." },
      method: "rules",
    };
  }, `${asset.name} ${what}.`);
}

function newWeakness(s: Signal, asset: Asset): Incident | null {
  const opened = s.data.opened as { id: string; title: string; severity: Sev; rule: string }[];
  if (!opened?.length) return null;
  const lastDeploy = recent(asset.id, ["deploy.succeeded"], 48 * 3_600_000, s.at)[0];
  const allDeps = opened.every((f) => f.rule.startsWith("dependency."));
  const allSite = opened.every((f) => f.rule.startsWith("web."));
  const cls: Classification = allSite && !lastDeploy ? "configuration_mistake" : "application_defect";
  const sev = opened.reduce<Sev>((w, f) => worst(w, (SEV_ORDER.includes(f.severity) ? f.severity : "low") as Sev), "low");
  return upsert(s, "weakness", cls, sev, (prev) => ({
    title: lastDeploy ? `New serious weakness in ${asset.name} after a deployment` : allDeps ? `New vulnerability disclosed in a package ${asset.name} uses` : `New serious weakness in ${asset.name}`,
    summary: `The latest assessment found ${opened.length} new critical or high ${opened.length === 1 ? "finding" : "findings"}.`,
    evidence: [...(prev?.evidence ?? []), { text: `New: ${opened.map((f) => `"${f.title}" (${f.severity})`).join("; ")}.`, signals: [s.id] }, ...(lastDeploy ? [{ text: `Version ${String(lastDeploy.data.commit || "").slice(0, 7)} was deployed before this assessment.`, signals: [lastDeploy.id] }] : [])],
    confidence: lastDeploy ? { level: "medium", why: "The finding is new since the deployment; the deployment is the most likely source." } : allDeps ? { level: "high", why: "The finding comes from a published vulnerability database." } : { level: "medium", why: "The finding is new; what changed is not visible from here." },
    probableCause: lastDeploy ? "The new version introduced it." : allDeps ? "A vulnerability was newly published for a package the app uses." : allSite ? "A change in the site's settings or hosting." : "A recent change to the code or its packages.",
    alternatives: ["The check itself became stricter in a Lucent Shield update.", "It existed before but the earlier assessment could not see it."],
    nextSteps: ["Open the findings to see exactly where and how to fix them.", "Assign them to someone on the Findings page.", ...(lastDeploy ? ["If it is serious and easy to exploit, consider rolling back while it is fixed."] : [])],
    humanReview: { needed: sev === "critical", why: sev === "critical" ? "A critical weakness is open." : "Track it on the Findings page." },
    method: "rules",
  }), `New: ${opened.map((f) => f.title).join("; ")}.`);
}

/** When what an app reports through the SDK deserves a person's attention. */
export const APP_THRESHOLD = { loginFailed: 20, perSourceFailed: 10, usersPerSource: 5, accessDenied: 30, perSourceDenied: 15, errors: 25 };

function appEvents(s: Signal, asset: Asset): Incident | null {
  const d = s.data, c = d.counts ?? {};
  const sources: any[] = d.sources ?? [];
  const guessing = sources.filter((x) => x.loginFailed >= APP_THRESHOLD.perSourceFailed || x.users >= APP_THRESHOLD.usersPerSource);
  const takeover = guessing.filter((x) => x.loginSucceeded > 0);
  const probing = sources.filter((x) => x.accessDenied >= APP_THRESHOLD.perSourceDenied);
  let inc: Incident | null = null;
  if (c.loginFailed >= APP_THRESHOLD.loginFailed || guessing.length) {
    inc = upsert(s, "app-logins", "suspicious_activity", takeover.length ? "high" : "medium", (prev) => ({
      title: takeover.length ? `Possible account takeover in ${asset.name}` : sources.some((x) => x.users >= APP_THRESHOLD.usersPerSource) ? `Credential stuffing against ${asset.name}` : `Password guessing against ${asset.name}`,
      summary: `${asset.name} reported ${c.loginFailed} failed sign-ins${guessing.length ? `, ${guessing.length === 1 ? "most from one address" : `from ${guessing.length} busy addresses`}` : ""}${takeover.length ? `, and a sign-in that worked from an address that had been failing` : ""}.`,
      evidence: [...(prev?.evidence ?? []), { text: `${c.loginFailed} failed and ${c.loginSucceeded} successful sign-ins between ${String(d.from).slice(11, 16)} and ${String(d.to).slice(11, 16)} UTC. ${guessing.slice(0, 3).map((x) => `${x.ip}: ${x.loginFailed} failed${x.users ? ` across ${x.users} accounts` : ""}${x.loginSucceeded ? `, ${x.loginSucceeded} succeeded` : ""}`).join("; ")}`, signals: [s.id] }],
      confidence: { level: guessing.length ? "high" : "medium", why: "The app itself reported these sign-ins through the Lucent Shield SDK." },
      probableCause: takeover.length ? "Someone guessed or already had a working password." : "Automated password guessing, or a list of stolen passwords being tried.",
      alternatives: ["A misconfigured client retrying with an old password.", "Your own load or security testing."],
      nextSteps: [...(takeover.length ? ["Reset the password of the account that signed in from the busy address, and end its sessions."] : []), "Rate-limit sign-ins per address and per account.", "Turn on two-step login for your users if the app has it.", ...(guessing[0] ? [`Consider blocking ${guessing[0].ip} if it continues.`] : [])],
      humanReview: { needed: takeover.length > 0, why: takeover.length ? "A sign-in succeeded from an address that was guessing passwords." : "Review when convenient." },
      method: "rules",
    }), `${c.loginFailed} more failed sign-ins.`);
  }
  if (c.accessDenied >= APP_THRESHOLD.accessDenied || probing.length) {
    inc = upsert(s, "app-probing", "suspicious_activity", "medium", (prev) => ({
      title: `Someone is trying pages they may not open in ${asset.name}`,
      summary: `${asset.name} refused ${c.accessDenied} requests${probing.length ? `, mostly from ${probing.map((x) => x.ip).slice(0, 2).join(" and ")}` : ""}.`,
      evidence: [...(prev?.evidence ?? []), { text: `${c.accessDenied} refused requests (401 or 403). ${(d.samples ?? []).filter((x: any) => x.kind === "accessDenied").slice(0, 3).map((x: any) => `${x.ip} ${x.path}`).join("; ")}`, signals: [s.id] }],
      confidence: { level: probing.length ? "high" : "medium", why: "The app reported each refusal itself." },
      probableCause: "Someone exploring for pages or data they should not reach, such as other users' records.",
      alternatives: ["A front end calling an endpoint without the right session after a change.", "Expired sessions retrying."],
      nextSteps: ["Check the paths in the evidence: are they other users' records or admin pages?", "Make sure every refused request is refused by the server, not only hidden in the interface."],
      humanReview: { needed: false, why: "Refused requests did not get through; review when convenient." },
      method: "rules",
    }), `${c.accessDenied} more refused requests.`);
  }
  if (c.error >= APP_THRESHOLD.errors) {
    const deploy = recent(asset.id, ["deploy.succeeded"], 2 * 3_600_000, s.at)[0];
    inc = upsert(s, "app-errors", "application_defect", c.error >= 100 ? "high" : "medium", (prev) => ({
      title: `${asset.name} is failing${deploy ? " after a deployment" : ""}`,
      summary: `${asset.name} reported ${c.error} errors${deploy ? `, starting after version ${String(deploy.data.commit ?? "").slice(0, 7)} was deployed` : ""}.`,
      evidence: [...(prev?.evidence ?? []), { text: `${c.error} errors. ${(d.errors ?? []).slice(0, 3).map((x: any) => `${x.name}: ${x.message} (${x.count})${x.path ? ` at ${x.path}` : ""}`).join("; ")}`, signals: [s.id, ...(deploy ? [deploy.id] : [])] }],
      confidence: { level: "high", why: "The app reported these errors itself." },
      probableCause: deploy ? "A defect in the new version." : "A defect, or a service the app depends on (database, payment provider) failing.",
      alternatives: ["Unusual input from an attacker causing errors.", "A spike in traffic beyond what the app can handle."],
      nextSteps: [...(deploy ? ["Roll back to the version before if users are affected."] : []), "Read the app's logs for the error messages in the evidence."],
      humanReview: { needed: c.error >= 100, why: c.error >= 100 ? "Many errors: users are probably affected." : "Review when convenient." },
      method: "rules",
    }), `${c.error} more errors.`);
  }
  return inc;
}

function correlate(s: Signal, asset: Asset | null): Incident | null {
  if (!asset) return null;
  let inc: Incident | null = null;
  if (s.type === "shield.attacks") inc = attacks(s, asset);
  else if (["deploy.failed", "app.crashed", "app.restarted", "scan.unreachable"].includes(s.type)) inc = availability(s, asset);
  else if (s.type === "scan.new_serious") inc = newWeakness(s, asset);
  else if (s.type === "sdk.events") inc = appEvents(s, asset);
  else if (s.type === "scan.recovered") {
    const cur = openIncident(s.orgId, s.assetId, "availability");
    if (cur) { attach(s.id, cur.id); addEvent(cur.id, "signal", `${asset.name} answered again in the latest assessment.`, null, s.at); return get(s.orgId, cur.id)!; }
  }
  return inc;
}

/* ---------------- reading and handling ---------------- */

const SELECT = `SELECT i.*, json_extract(a.doc, '$.name') AS asset_name, (SELECT COUNT(*) FROM signals s WHERE s.incident_id = i.id) AS n FROM incidents i LEFT JOIN assets a ON a.id = i.asset_id`;
function rowTo(r: any): Incident {
  const doc = JSON.parse(r.doc);
  const { _humanClass, _resolution, ...diagnosis } = doc;
  return { id: r.id, orgId: r.org_id, assetId: r.asset_id, assetName: r.asset_name ?? "(removed asset)", rule: r.rule, classification: r.classification, severity: r.severity, status: r.status, openedAt: r.opened_at, updatedAt: r.updated_at, resolvedAt: r.resolved_at, signals: r.n, diagnosis, resolution: _resolution };
}

export function list(orgId: string, f: { status?: string; limit?: number; offset?: number; assetIds?: string[] | null } = {}): { incidents: Incident[]; total: number } {
  const where = ["i.org_id = ?"];
  const args: (string | number)[] = [orgId];
  if (f.assetIds) { where.push("i.asset_id IN (SELECT value FROM json_each(?))"); args.push(JSON.stringify(f.assetIds)); }
  if (f.status === "active") where.push("i.status != 'resolved'");
  else if (f.status && ["open", "investigating", "resolved"].includes(f.status)) { where.push("i.status = ?"); args.push(f.status); }
  const limit = Math.min(Math.max(1, f.limit ?? 50), 200);
  const total = (db.prepare(`SELECT COUNT(*) AS n FROM incidents i WHERE ${where.join(" AND ")}`).get(...args) as { n: number }).n;
  const rows = db.prepare(`${SELECT} WHERE ${where.join(" AND ")} ORDER BY i.status = 'resolved', CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, i.updated_at DESC LIMIT ${limit} OFFSET ${Math.max(0, f.offset ?? 0)}`).all(...args) as any[];
  return { incidents: rows.map(rowTo), total };
}

export function get(orgId: string, id: string): (Incident & { timeline: { at: string; actorEmail: string | null; kind: string; text: string }[]; signalList: Signal[] }) | undefined {
  const r = db.prepare(`${SELECT} WHERE i.id = ? AND i.org_id = ?`).get(id, orgId);
  if (!r) return undefined;
  const timeline = (db.prepare("SELECT at, actor_email, kind, text FROM incident_events WHERE incident_id = ? ORDER BY id").all(id) as any[]).map((e) => ({ at: e.at, actorEmail: e.actor_email, kind: e.kind, text: e.text }));
  const signalList = (db.prepare("SELECT * FROM signals WHERE incident_id = ? ORDER BY at DESC LIMIT 100").all(id) as any[]).map((x) => ({ id: x.id, orgId: x.org_id, assetId: x.asset_id, at: x.at, source: x.source, type: x.type, data: JSON.parse(x.doc), incidentId: x.incident_id }));
  return { ...rowTo(r), timeline, signalList };
}

export class IncidentError extends Error {}

/** A person moves an incident along, or reclassifies it. Confirming a security incident needs a reason. */
export function update(orgId: string, id: string, change: { status?: IncidentStatus; classification?: Classification; note?: string }, actorEmail: string): Incident {
  const cur = get(orgId, id);
  if (!cur) throw new IncidentError("Not found.");
  const note = String(change.note ?? "").trim().slice(0, 1000);
  return tx(() => {
    const doc = JSON.parse((db.prepare("SELECT doc FROM incidents WHERE id = ?").get(id) as any).doc);
    if (change.classification && change.classification !== cur.classification) {
      if (!(change.classification in CLASS_TEXT)) throw new IncidentError("Unknown classification.");
      if (change.classification === "confirmed_incident" && note.length < 10) throw new IncidentError("Say what confirms it (at least 10 characters). It goes into the timeline and the Trust Ledger.");
      doc._humanClass = true;
      db.prepare("UPDATE incidents SET classification = ?, doc = ? WHERE id = ?").run(change.classification, JSON.stringify(doc), id);
      addEvent(id, "classified", `Classified as ${CLASS_TEXT[change.classification]}${note ? `: ${note}` : ""}`, actorEmail);
    }
    if (change.status && change.status !== cur.status) {
      if (!["open", "investigating", "resolved"].includes(change.status)) throw new IncidentError("Unknown status.");
      if (change.status === "resolved" && (cur.severity === "high" || cur.severity === "critical") && note.length < 5) throw new IncidentError("Write what was done to resolve it.");
      if (change.status === "resolved") doc._resolution = note || undefined;
      db.prepare(`UPDATE incidents SET status = ?, resolved_at = ?, updated_at = ?, doc = ? WHERE id = ?`).run(change.status, change.status === "resolved" ? new Date().toISOString() : null, new Date().toISOString(), JSON.stringify(doc), id);
      addEvent(id, "status", `${change.status === "resolved" ? "Resolved" : change.status === "investigating" ? "Investigation started" : "Reopened"}${note ? `: ${note}` : ""}`, actorEmail);
    } else if (note && !change.classification) addEvent(id, "note", note, actorEmail);
    return get(orgId, id)!;
  });
}

export function metrics(orgId: string, now = Date.now(), assetIds: string[] | null = null) {
  const S = assetIds ? " AND asset_id IN (SELECT value FROM json_each(?))" : "";
  const A = assetIds ? [JSON.stringify(assetIds)] : [];
  const open = db.prepare(`SELECT severity, COUNT(*) AS n FROM incidents WHERE org_id = ?${S} AND status != 'resolved' GROUP BY severity`).all(orgId, ...A) as { severity: Sev; n: number }[];
  const since90 = new Date(now - 90 * 86_400_000).toISOString();
  const res = db.prepare(`SELECT opened_at, resolved_at FROM incidents WHERE org_id = ?${S} AND status = 'resolved' AND resolved_at >= ?`).all(orgId, ...A, since90) as { opened_at: string; resolved_at: string }[];
  const hours = res.map((r) => (Date.parse(r.resolved_at) - Date.parse(r.opened_at)) / 3_600_000);
  const day = new Date(now - 86_400_000).toISOString();
  const blocked24h = (db.prepare(`SELECT doc FROM signals WHERE org_id = ?${S} AND type = 'shield.attacks' AND at >= ?`).all(orgId, ...A, day) as any[]).reduce((n, r) => n + (JSON.parse(r.doc).blocked ?? 0), 0);
  return {
    active: open.reduce((n, r) => n + r.n, 0),
    activeBySeverity: Object.fromEntries(SEV_ORDER.map((s) => [s, open.find((r) => r.severity === s)?.n ?? 0])),
    resolved90: res.length,
    meanHoursToResolve: hours.length ? Math.round((hours.reduce((a, b) => a + b, 0) / hours.length) * 10) / 10 : null,
    attacksBlocked24h: blocked24h,
    signals24h: (db.prepare(`SELECT COUNT(*) AS n FROM signals WHERE org_id = ?${S} AND at >= ?`).get(orgId, ...A, day) as { n: number }).n,
  };
}
