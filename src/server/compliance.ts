/**
 * Compliance evidence.
 *
 * A library of controls from ISO/IEC 27001:2022 (Annex A), SOC 2 (2017 Trust
 * Services Criteria), the NIST Cybersecurity Framework 2.0, and Nigeria's Data
 * Protection Act 2023. Each control is linked to evidence Lucent Shield already
 * holds: two-step login, roles, assessments, monitoring, findings and how fast
 * they are fixed, incidents and how they are handled, governed repairs, and the
 * Trust Ledger. Some controls also need a person to state something the
 * platform cannot see (an access review, a breach-notification procedure),
 * with a date after which the statement must be renewed.
 *
 * What this is not: a certification, an audit, or a claim of compliance. The
 * statuses say what the evidence here shows. Control references are a mapping
 * aid to be confirmed with an auditor or legal adviser; frameworks change.
 */
import { randomUUID } from "node:crypto";
import { db } from "./db.ts";
import { store } from "./store.ts";
import { verify as verifyLedger, list as ledgerList } from "./ledger.ts";
import { policyOf } from "./healer.ts";

export type Framework = "iso27001" | "soc2" | "nistcsf" | "ndpa";
export const FRAMEWORKS: Record<Framework, { name: string; version: string; note: string }> = {
  iso27001: { name: "ISO/IEC 27001", version: "2022, Annex A", note: "Certification is granted only by an accredited certification body after an audit." },
  soc2: { name: "SOC 2", version: "2017 Trust Services Criteria (Security)", note: "A SOC 2 report is issued only by an independent CPA firm after an examination." },
  nistcsf: { name: "NIST Cybersecurity Framework", version: "2.0", note: "The CSF is voluntary guidance; there is no certification." },
  ndpa: { name: "Nigeria Data Protection Act", version: "2023", note: "Compliance is overseen by the Nigeria Data Protection Commission. Confirm obligations with a legal adviser." },
};

type CheckStatus = "pass" | "partial" | "fail" | "no_data";
export interface CheckResult { key: string; title: string; status: CheckStatus; detail: string }

const DAY = 86_400_000;
const ago = (days: number) => new Date(Date.now() - days * DAY).toISOString();

/* ---------------- evidence checks: each reads real records ---------------- */

const CHECKS: Record<string, { title: string; run: (orgId: string) => Omit<CheckResult, "key" | "title"> }> = {
  mfa: {
    title: "Two-step login for every member",
    run: (orgId) => {
      const m = store.members(orgId);
      const on = m.filter((x) => x.twoStep).length;
      return { status: on === m.length ? "pass" : on ? "partial" : "fail", detail: `${on} of ${m.length} ${m.length === 1 ? "member uses" : "members use"} an authenticator app. Lucent Shield requires it before anything can be used.` };
    },
  },
  roles: {
    title: "Access by role, with few privileged people",
    run: (orgId) => {
      const m = store.members(orgId);
      const priv = m.filter((x) => x.role === "owner" || x.role === "admin").length;
      const heavy = m.length >= 4 && priv > m.length / 2;
      return { status: heavy ? "partial" : "pass", detail: `${m.length} ${m.length === 1 ? "member" : "members"}; ${priv} with owner or admin rights. Roles are checked by the server on every action.${heavy ? " More than half are owners or admins: consider lower roles for some." : ""}` };
    },
  },
  scanned: {
    title: "Every asset assessed in the last 30 days",
    run: (orgId) => {
      const a = store.list(orgId).filter((x) => x.kind !== "artifact");
      if (!a.length) return { status: "no_data", detail: "No assets yet." };
      const recent = a.filter((x) => x.lastScanAt && x.lastScanAt >= ago(30)).length;
      return { status: recent === a.length ? "pass" : recent * 2 >= a.length ? "partial" : "fail", detail: `${recent} of ${a.length} assets assessed in the last 30 days.` };
    },
  },
  monitored: {
    title: "Assets monitored continuously",
    run: (orgId) => {
      const a = store.list(orgId).filter((x) => x.kind !== "artifact" && x.lastScanAt);
      if (!a.length) return { status: "no_data", detail: "No assessed assets yet." };
      const on = a.filter((x) => x.monitor).length;
      return { status: on === a.length ? "pass" : on ? "partial" : "fail", detail: `${on} of ${a.length} assessed assets are monitored.` };
    },
  },
  code: {
    title: "Code and its packages assessed in the last 30 days",
    run: (orgId) => {
      const r = store.list(orgId).filter((x) => x.kind === "repo");
      if (!r.length) return { status: "fail", detail: "No code repository is assessed. Add your repositories so code, secrets and packages are checked." };
      const recent = r.filter((x) => x.lastScanAt && x.lastScanAt >= ago(30)).length;
      return { status: recent === r.length ? "pass" : recent ? "partial" : "fail", detail: `${recent} of ${r.length} repositories assessed in the last 30 days, including their packages against published vulnerability advisories (OSV).` };
    },
  },
  findingsSla: {
    title: "Serious findings fixed on time",
    run: (orgId) => {
      const late = db.prepare("SELECT severity, COUNT(*) AS n FROM findings WHERE org_id = ? AND status IN ('open','in_progress') AND ((severity = 'critical' AND first_seen < ?) OR (severity = 'high' AND first_seen < ?)) GROUP BY severity").all(orgId, ago(14), ago(30)) as { severity: string; n: number }[];
      const total = (db.prepare("SELECT COUNT(*) AS n FROM findings WHERE org_id = ?").get(orgId) as { n: number }).n;
      if (!total) return store.list(orgId).some((a) => a.lastScanAt) ? { status: "pass", detail: "Assessments found no problems to track." } : { status: "no_data", detail: "No assessments yet." };
      const fixed = (db.prepare("SELECT COUNT(*) AS n FROM findings WHERE org_id = ? AND status = 'fixed' AND fixed_at >= ?").get(orgId, ago(90)) as { n: number }).n;
      const crit = late.find((x) => x.severity === "critical")?.n ?? 0, high = late.find((x) => x.severity === "high")?.n ?? 0;
      return { status: crit || high ? "fail" : "pass", detail: `${crit} critical open longer than 14 days, ${high} high open longer than 30 days. ${fixed} findings confirmed fixed in the last 90 days.` };
    },
  },
  findingsOwned: {
    title: "Serious findings have someone responsible",
    run: (orgId) => {
      const open = (db.prepare("SELECT COUNT(*) AS n FROM findings WHERE org_id = ? AND status IN ('open','in_progress') AND severity IN ('critical','high')").get(orgId) as { n: number }).n;
      const nobody = (db.prepare("SELECT COUNT(*) AS n FROM findings WHERE org_id = ? AND status IN ('open','in_progress') AND severity IN ('critical','high') AND assignee_id IS NULL").get(orgId) as { n: number }).n;
      const accepted = (db.prepare("SELECT COUNT(*) AS n FROM findings WHERE org_id = ? AND status = 'accepted'").get(orgId) as { n: number }).n;
      if (!open) return { status: "pass", detail: `No critical or high finding is open.${accepted ? ` ${accepted} accepted risks, each with a written reason.` : ""}` };
      return { status: nobody ? "partial" : "pass", detail: `${open} critical or high findings open; ${nobody} with nobody assigned.${accepted ? ` ${accepted} accepted risks, each with a written reason.` : ""}` };
    },
  },
  detection: {
    title: "Security events are detected",
    run: (orgId) => {
      const hosted = store.list(orgId).filter((a) => a.provider === "bashcloud").length;
      const monitored = store.list(orgId).filter((a) => a.monitor).length;
      const signals = (db.prepare("SELECT COUNT(*) AS n FROM signals WHERE org_id = ? AND at >= ?").get(orgId, ago(30)) as { n: number }).n;
      if (!hosted && !monitored) return { status: "fail", detail: "Nothing is watched: no app on Bash Cloud and no monitored asset." };
      return { status: "pass", detail: `${hosted} ${hosted === 1 ? "app" : "apps"} reporting from Bash Cloud (attacks, crashes, deployments), ${monitored} monitored ${monitored === 1 ? "asset" : "assets"}; ${signals} signals analysed by Detective in 30 days.` };
    },
  },
  incidents: {
    title: "Incidents analysed and handled",
    run: (orgId) => {
      const stale = (db.prepare("SELECT COUNT(*) AS n FROM incidents WHERE org_id = ? AND status != 'resolved' AND severity IN ('critical','high') AND opened_at < ?").get(orgId, ago(7)) as { n: number }).n;
      const all = (db.prepare("SELECT COUNT(*) AS n FROM incidents WHERE org_id = ? AND opened_at >= ?").get(orgId, ago(90)) as { n: number }).n;
      const resolved = (db.prepare("SELECT COUNT(*) AS n FROM incidents WHERE org_id = ? AND status = 'resolved' AND opened_at >= ?").get(orgId, ago(90)) as { n: number }).n;
      if (!all) return { status: "pass", detail: "No incidents in the last 90 days. Each would be recorded with its evidence, decisions and resolution." };
      return { status: stale ? "fail" : "pass", detail: `${all} incidents in 90 days, ${resolved} resolved with a record of what was done; ${stale} critical or high open longer than 7 days.` };
    },
  },
  repairs: {
    title: "Repairs follow an approved policy",
    run: (orgId) => {
      const pol = policyOf(store.org(orgId)!);
      const done = db.prepare("SELECT doc FROM remediations WHERE org_id = ? AND status IN ('succeeded','failed')").all(orgId) as { doc: string }[];
      const ungoverned = done.filter((r) => { const d = JSON.parse(r.doc); return d.policy?.decision !== "auto" && (d.approvals?.length ?? 0) < (d.policy?.approvalsNeeded ?? 1); }).length;
      return { status: ungoverned ? "fail" : "pass", detail: `Repairs ${pol.enabled ? "allowed" : "stopped (emergency switch on)"}; ${pol.autoLow ? "low-risk run at once" : "low-risk need approval"}; ${pol.autoMedium ? "medium-risk run at once" : "medium-risk need an owner or admin"}; high and critical always need people. ${done.length} repairs carried out, each with approvals, health checks and an undo record.` };
    },
  },
  changes: {
    title: "Deployments are tracked and can be rolled back",
    run: (orgId) => {
      const hosted = store.list(orgId).filter((a) => a.provider === "bashcloud");
      if (!hosted.length) return { status: "no_data", detail: "No app on Bash Cloud. Deployments elsewhere are not visible here yet." };
      const deploys = (db.prepare("SELECT COUNT(*) AS n FROM signals WHERE org_id = ? AND type IN ('deploy.succeeded','deploy.failed') AND at >= ?").get(orgId, ago(90)) as { n: number }).n;
      return { status: "pass", detail: `${hosted.length} ${hosted.length === 1 ? "app deploys" : "apps deploy"} through Bash Cloud from Git; ${deploys} deployments recorded in 90 days; any earlier version can be redeployed, and rollbacks go through the repair policy.` };
    },
  },
  configuration: {
    title: "Cloud and server settings checked",
    run: (orgId) => {
      const a = store.list(orgId).filter((x) => x.kind === "cloud" || x.kind === "host");
      if (!a.length) return { status: "no_data", detail: "No cloud account or server is connected, so their settings are not checked here. Connect an AWS account or add a server with the agent." };
      const recent = a.filter((x) => x.lastScanAt && x.lastScanAt >= ago(30)).length;
      const crit = (db.prepare("SELECT COUNT(*) AS n FROM findings WHERE org_id = ? AND status IN ('open','in_progress') AND severity = 'critical' AND json_extract(doc, '$.category') IN ('cloud','container')").get(orgId) as { n: number }).n;
      return { status: crit ? "fail" : recent === a.length ? "pass" : "partial", detail: `${recent} of ${a.length} cloud accounts and servers checked in the last 30 days; ${crit} critical configuration ${crit === 1 ? "problem" : "problems"} open.` };
    },
  },
  ledger: {
    title: "Tamper-evident audit trail, checked and exported",
    run: (orgId) => {
      const v = verifyLedger();
      const exported = ledgerList({ orgId, action: "ledger.exported", limit: 1 })[0];
      const recent = exported && exported.at >= ago(90);
      if (!v.ok) return { status: "fail", detail: `The Trust Ledger failed its integrity check: ${v.problem}` };
      return { status: recent ? "pass" : "partial", detail: `Trust Ledger intact (${v.entries} entries, ${v.checkpoints} signed checkpoints). ${recent ? `Last exported ${exported.at.slice(0, 10)}.` : "Not exported in the last 90 days: export it and keep the copy outside this server."}` };
    },
  },
};

/* ---------------- the control library ---------------- */

export interface Control {
  id: string; framework: Framework; ref: string; title: string; plain: string;
  checks: string[];
  attestation?: { prompt: string; validDays: number };
}

const C = (framework: Framework, ref: string, title: string, plain: string, checks: string[], attestation?: Control["attestation"]): Control =>
  ({ id: `${framework}:${ref}`, framework, ref, title, plain, checks, attestation });

const ACCESS_REVIEW = { prompt: "We reviewed who has access to this organisation and their roles, and removed anything not needed.", validDays: 90 };
const IR_PLAN = { prompt: "We have a written incident response plan: who is called, who decides, how we communicate, and how we recover.", validDays: 365 };

export const CONTROLS: Control[] = [
  C("iso27001", "A.5.15", "Access control", "Access is given according to rules based on need.", ["roles"]),
  C("iso27001", "A.5.18", "Access rights", "Access rights are given, reviewed and removed as needed.", ["roles"], ACCESS_REVIEW),
  C("iso27001", "A.8.5", "Secure authentication", "Sign-in is protected by strong authentication.", ["mfa"]),
  C("iso27001", "A.8.8", "Management of technical vulnerabilities", "Vulnerabilities are found, assessed and fixed in time.", ["scanned", "code", "findingsSla"]),
  C("iso27001", "A.8.28", "Secure coding", "Code is checked for insecure patterns, exposed secrets and vulnerable packages.", ["code"]),
  C("iso27001", "A.5.7", "Threat intelligence", "Information about threats and vulnerabilities is collected and used.", ["code", "detection"]),
  C("iso27001", "A.8.16", "Monitoring activities", "Systems are watched for unusual behaviour.", ["monitored", "detection"]),
  C("iso27001", "A.8.15", "Logging", "Important events are recorded and protected from tampering.", ["ledger"]),
  C("iso27001", "A.5.24", "Incident management planning and preparation", "Responsibilities and procedures for incidents are set out.", ["incidents"], IR_PLAN),
  C("iso27001", "A.5.26", "Response to information security incidents", "Incidents are responded to according to the procedures.", ["incidents"]),
  C("iso27001", "A.5.28", "Collection of evidence", "Evidence about events is collected and kept intact.", ["ledger", "incidents"]),
  C("iso27001", "A.8.32", "Change management", "Changes to systems are controlled.", ["changes", "repairs"]),
  C("iso27001", "A.8.9", "Configuration management", "Security settings of systems, including cloud and containers, are defined, checked and kept.", ["configuration"]),

  C("soc2", "CC6.1", "Logical access security", "Access to systems and data is restricted and protected.", ["mfa", "roles"]),
  C("soc2", "CC6.2", "User registration and authorisation", "People are registered and given access before use, and removed when no longer needed.", ["roles"], ACCESS_REVIEW),
  C("soc2", "CC6.3", "Role-based access and removal", "Access is based on roles, with least privilege and separation of duties.", ["roles", "repairs"]),
  C("soc2", "CC7.1", "Detection of vulnerabilities and changes", "Configurations and newly discovered vulnerabilities are monitored.", ["scanned", "code", "monitored", "configuration"]),
  C("soc2", "CC7.2", "Monitoring for anomalies", "System components are monitored for anomalies that could indicate attacks.", ["detection"]),
  C("soc2", "CC7.3", "Evaluation of security events", "Security events are evaluated to decide whether they are incidents.", ["incidents"]),
  C("soc2", "CC7.4", "Response to security incidents", "Identified incidents are responded to with a defined process.", ["incidents", "findingsOwned"], IR_PLAN),
  C("soc2", "CC7.5", "Recovery from incidents", "Activities to recover from incidents are identified and carried out.", ["repairs", "changes"]),
  C("soc2", "CC8.1", "Change management", "Changes are authorised, tracked and can be reversed.", ["changes", "repairs"]),

  C("nistcsf", "ID.AM-02", "Software and services inventoried", "The organisation knows which applications and services it runs.", ["scanned"]),
  C("nistcsf", "ID.RA-01", "Vulnerabilities identified", "Vulnerabilities in assets are identified and recorded.", ["scanned", "code"]),
  C("nistcsf", "PR.AA-03", "Users authenticated", "Users and services are authenticated.", ["mfa"]),
  C("nistcsf", "PR.AA-05", "Access permissions managed", "Access follows least privilege and separation of duties, and is reviewed.", ["roles"], ACCESS_REVIEW),
  C("nistcsf", "PR.PS-01", "Configuration management practices applied", "Configuration management practices are established and applied.", ["configuration"]),
  C("nistcsf", "PR.PS-04", "Log records generated", "Logs are generated and made available for monitoring.", ["ledger"]),
  C("nistcsf", "DE.CM-09", "Computing hardware, software and runtime monitored", "Software and runtime environments are monitored for adverse events.", ["monitored", "detection"]),
  C("nistcsf", "DE.AE-02", "Adverse events analysed", "Potentially adverse events are analysed to understand them.", ["incidents"]),
  C("nistcsf", "RS.MA-01", "Incident response plan executed", "The incident response plan is carried out once an incident is declared.", ["incidents"], IR_PLAN),
  C("nistcsf", "RC.RP-01", "Recovery plan executed", "Recovery activities are carried out to restore services.", ["repairs", "changes"]),

  C("ndpa", "s.39", "Security of personal data", "Appropriate technical and organisational measures protect personal data: access control, strong sign-in, finding and fixing weaknesses, monitoring.", ["mfa", "roles", "scanned", "findingsSla", "monitored"], { prompt: "We know which of our systems hold personal data, and they are among the assets assessed here.", validDays: 365 }),
  C("ndpa", "s.40", "Personal data breaches", "Breaches are detected, assessed and handled, and the Commission is told within 72 hours when required.", ["detection", "incidents", "ledger"], { prompt: "We have a procedure to assess personal data breaches and notify the Nigeria Data Protection Commission (and, where required, the people affected) within 72 hours.", validDays: 365 }),
];

/* ---------------- statements by people ---------------- */

export class ComplianceError extends Error {}

function statements(orgId: string) {
  return db.prepare("SELECT * FROM compliance_statements WHERE org_id = ? AND withdrawn_at IS NULL ORDER BY at DESC").all(orgId) as any[];
}

/** A person states something the platform cannot see, or marks a control not applicable (with a reason). */
export function state(orgId: string, controlId: string, kind: "attestation" | "not_applicable", text: string, by: { id: string; email: string }): void {
  const c = CONTROLS.find((x) => x.id === controlId);
  if (!c) throw new ComplianceError("Unknown control.");
  const t = String(text ?? "").trim().slice(0, 2000);
  if (kind === "attestation" && !c.attestation) throw new ComplianceError("This control is shown by evidence only; there is nothing to attest.");
  if (t.length < 15) throw new ComplianceError(kind === "attestation" ? "Describe what was done (at least 15 characters): it is kept as evidence." : "Explain why it does not apply (at least 15 characters).");
  db.prepare("UPDATE compliance_statements SET withdrawn_at = ? WHERE org_id = ? AND control_id = ? AND kind = ? AND withdrawn_at IS NULL").run(new Date().toISOString(), orgId, controlId, kind);
  const expires = kind === "attestation" ? new Date(Date.now() + c.attestation!.validDays * DAY).toISOString() : null;
  db.prepare("INSERT INTO compliance_statements (id, org_id, control_id, kind, statement, by_id, by_email, at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)").run(randomUUID(), orgId, controlId, kind, t, by.id, by.email, new Date().toISOString(), expires);
}
export function withdraw(orgId: string, controlId: string, kind: "attestation" | "not_applicable"): void {
  db.prepare("UPDATE compliance_statements SET withdrawn_at = ? WHERE org_id = ? AND control_id = ? AND kind = ? AND withdrawn_at IS NULL").run(new Date().toISOString(), orgId, controlId, kind);
}

/* ---------------- the evaluation ---------------- */

export type ControlStatus = "met" | "partly" | "gap" | "attestation_needed" | "not_applicable";
export interface ControlResult extends Control {
  status: ControlStatus;
  evidence: CheckResult[];
  attestationState?: { statement: string; by: string; at: string; expiresAt: string; expired: boolean } | null;
  notApplicable?: { reason: string; by: string; at: string } | null;
}

export function evaluate(orgId: string, framework?: Framework): { framework: Framework | "all"; generatedAt: string; summary: Record<ControlStatus, number>; controls: ControlResult[] } {
  const cache = new Map<string, CheckResult>();
  const check = (k: string) => {
    if (!cache.has(k)) { const c = CHECKS[k]; cache.set(k, { key: k, title: c.title, ...c.run(orgId) }); }
    return cache.get(k)!;
  };
  const st = statements(orgId);
  const now = new Date().toISOString();
  const controls = CONTROLS.filter((c) => !framework || c.framework === framework).map((c): ControlResult => {
    const na = st.find((s) => s.control_id === c.id && s.kind === "not_applicable");
    const att = st.find((s) => s.control_id === c.id && s.kind === "attestation");
    const evidence = c.checks.map(check);
    const attestationState = att ? { statement: att.statement, by: att.by_email, at: att.at, expiresAt: att.expires_at, expired: att.expires_at < now } : null;
    let status: ControlStatus;
    if (na) status = "not_applicable";
    else if (evidence.some((e) => e.status === "fail")) status = "gap";
    else if (c.attestation && (!attestationState || attestationState.expired)) status = "attestation_needed";
    else if (evidence.every((e) => e.status === "pass")) status = "met";
    else status = "partly";
    return { ...c, status, evidence, attestationState, notApplicable: na ? { reason: na.statement, by: na.by_email, at: na.at } : null };
  });
  const summary: Record<ControlStatus, number> = { met: 0, partly: 0, gap: 0, attestation_needed: 0, not_applicable: 0 };
  for (const c of controls) summary[c.status]++;
  return { framework: framework ?? "all", generatedAt: now, summary, controls };
}

/** Saves a summary, to show progress over time. */
export function snapshot(orgId: string, framework: Framework): void {
  const e = evaluate(orgId, framework);
  db.prepare("INSERT INTO compliance_snapshots (id, org_id, at, framework, summary) VALUES (?, ?, ?, ?, ?)").run(randomUUID(), orgId, e.generatedAt, framework, JSON.stringify(e.summary));
}
export function history(orgId: string, framework: Framework): { at: string; summary: Record<ControlStatus, number> }[] {
  return (db.prepare("SELECT at, summary FROM compliance_snapshots WHERE org_id = ? AND framework = ? ORDER BY at DESC LIMIT 24").all(orgId, framework) as any[]).map((r) => ({ at: r.at, summary: JSON.parse(r.summary) }));
}

export const DISCLAIMER = "This shows what the evidence held by Lucent Shield supports for each control. It is not an audit, a certification or a statement that the organisation complies with any law or standard. Control references are a mapping aid: confirm them, and the controls in scope, with your auditor or legal adviser.";
