/**
 * Editions, trials and prices: the one place that decides what an
 * organisation may do. The server checks these on every scan, every monitor
 * switch and every invitation; the browser only displays them.
 *
 *  Trials (one per person, ever: keyed by a hash of their email and, for Bash
 *  Cloud, their Bash Cloud account, so deleting and re-creating an account or
 *  redeploying an app does not start another):
 *   - Bash Cloud customers: 30 days, from activating Lucent Shield in Bash Cloud.
 *   - Everyone else: 14 days, from creating their account.
 *  After a trial: Community (3 scans a month, no monitoring). Findings,
 *  reports, the ledger and exports stay available; nothing is deleted.
 *
 *  Editions: Starter, Professional, Business (monthly or annual, a year costs
 *  10 months), and Enterprise, Sovereign and MSSP (by contract). Bash Cloud
 *  customers pay less on every priced edition.
 *
 * Prices can be changed with LUCENT_PRICES, e.g. {"starter":{"ngn":6000,"usd":5}},
 * and the Bash Cloud discount with LUCENT_BASHCLOUD_DISCOUNT (percent).
 * LUCENT_LIMITS=off removes every limit (development or a private installation).
 */
import { store, emailIdentity, type Org, type Edition } from "./store.ts";

export const TRIAL_DAYS = { external: 14, bashcloud: 30 } as const;
const DAY = 86_400_000;

export interface EditionInfo {
  code: Edition | "community" | "trial";
  name: string;
  /** Scans a month (per trial for the trial). null: no limit. */
  scans: number | null;
  monitored: number | null;
  members: number | null;
  /** Monthly price, or null when sold by contract. */
  ngn: number | null;
  usd: number | null;
  blurb: string;
  features: string[];
}

const BASE: EditionInfo[] = [
  { code: "starter", name: "Starter", scans: 60, monitored: 3, members: 3, ngn: 5_000, usd: 4, blurb: "Individuals and small software teams.", features: ["Code and website scans", "Assessment reports", "Trust Ledger"] },
  { code: "professional", name: "Professional", scans: 300, monitored: 15, members: 10, ngn: 15_000, usd: 12, blurb: "Growing businesses and technology companies.", features: ["Everything in Starter", "Team roles", "Ledger exports"] },
  { code: "business", name: "Business", scans: 1_500, monitored: 50, members: 50, ngn: 45_000, usd: 35, blurb: "Established companies with many applications and teams.", features: ["Everything in Professional", "Several organisations", "Priority support"] },
  { code: "enterprise", name: "Enterprise", scans: null, monitored: null, members: null, ngn: null, usd: null, blurb: "Large organisations with advanced governance needs.", features: ["Custom limits", "Single sign-on with your identity provider (planned)", "Dedicated support"] },
  { code: "sovereign", name: "Sovereign", scans: null, monitored: null, members: null, ngn: null, usd: null, blurb: "Governments and institutions that need the platform on their own infrastructure.", features: ["Installed on your servers", "Data stays in your country", "No outside AI service needed"] },
  { code: "mssp", name: "MSSP", scans: null, monitored: null, members: null, ngn: null, usd: null, blurb: "Managed security providers looking after many customers.", features: ["Many customer organisations", "Custom limits"] },
];
export const COMMUNITY: EditionInfo = { code: "community", name: "Community", scans: 3, monitored: 0, members: 1, ngn: 0, usd: 0, blurb: "For developers and learning: a few scans a month.", features: ["3 scans a month", "Reports", "Trust Ledger"] };
export const TRIAL: EditionInfo = { code: "trial", name: "Free trial", scans: 50, monitored: 3, members: 5, ngn: 0, usd: 0, blurb: "Everything in Starter, free.", features: [] };

/** Priced editions with any LUCENT_PRICES overrides. */
export function editions(): EditionInfo[] {
  let over: Record<string, { ngn?: number; usd?: number }> = {};
  try { over = JSON.parse(process.env.LUCENT_PRICES ?? "{}"); } catch { /* defaults */ }
  return BASE.map((e) => {
    const o = over[e.code] ?? {};
    return { ...e, ngn: Number.isFinite(o.ngn) && o.ngn! > 0 ? o.ngn! : e.ngn, usd: Number.isFinite(o.usd) && o.usd! > 0 ? o.usd! : e.usd };
  });
}
export const editionInfo = (code: string) => editions().find((e) => e.code === code);
export const bashCloudDiscount = (): number => {
  const n = Number(process.env.LUCENT_BASHCLOUD_DISCOUNT ?? 25);
  return Number.isFinite(n) && n >= 0 && n <= 90 ? n : 25;
};
export const limitsOff = () => (process.env.LUCENT_LIMITS ?? "").trim().toLowerCase() === "off";

/** What an organisation may do right now. */
export interface Entitlement {
  code: EditionInfo["code"] | "admin";
  name: string;
  scanLimit: number | null;
  scansUsed: number;
  monitorLimit: number | null;
  memberLimit: number | null;
  /** When the trial or the paid edition ends. */
  endsAt: string | null;
  trialKind: "external" | "bashcloud" | null;
  /** Hosts on Bash Cloud (gets Bash Cloud prices). */
  bashCloud: boolean;
  discount: number;
  period: string;
}

export function entitlement(org: Org, platformAdmin: boolean, now = Date.now()): Entitlement {
  const bashCloud = !!org.bashCloud || org.trial?.kind === "bashcloud";
  const discount = bashCloud ? bashCloudDiscount() : 0;
  const used = (period: string) => (org.usage?.period === period ? org.usage.scans : 0);
  const month = new Date(now).toISOString().slice(0, 7);
  const base = { bashCloud, discount, trialKind: null as Entitlement["trialKind"] };
  if (platformAdmin || limitsOff()) return { ...base, code: "admin", name: platformAdmin ? "Platform admin" : "Unlimited", scanLimit: null, scansUsed: 0, monitorLimit: null, memberLimit: null, endsAt: null, period: "none" };
  const paid = org.plan && Date.parse(org.plan.paidUntil) > now ? editionInfo(org.plan.edition) : undefined;
  if (paid) return { ...base, code: paid.code, name: paid.name, scanLimit: paid.scans, scansUsed: used(month), monitorLimit: paid.monitored, memberLimit: paid.members, endsAt: org.plan!.paidUntil, period: month };
  if (org.trial && Date.parse(org.trial.endsAt) > now) {
    const period = `trial:${org.trial.startedAt}`;
    return { ...base, trialKind: org.trial.kind, code: "trial", name: org.trial.kind === "bashcloud" ? "Bash Cloud trial" : "Free trial", scanLimit: TRIAL.scans, scansUsed: used(period), monitorLimit: TRIAL.monitored, memberLimit: TRIAL.members, endsAt: org.trial.endsAt, period };
  }
  return { ...base, code: "community", name: COMMUNITY.name, scanLimit: COMMUNITY.scans, scansUsed: used(month), monitorLimit: COMMUNITY.monitored, memberLimit: COMMUNITY.members, endsAt: null, period: month };
}

/** Why a scan cannot run, or null if it can. */
export function scanBlocked(e: Entitlement): string | null {
  if (e.scanLimit === null || e.scansUsed < e.scanLimit) return null;
  if (e.code === "trial") return `Your trial's ${e.scanLimit} scans are used. Choose a plan to keep scanning.`;
  if (e.code === "community") return `Community includes ${e.scanLimit} scans a month and they are used. Choose a plan to keep scanning, or wait for next month.`;
  return `Your ${e.name} plan's ${e.scanLimit} scans for this month are used. They renew on the 1st, or choose a bigger plan.`;
}

/** Why monitoring cannot be turned on for one more asset, or null if it can. */
export function monitorBlocked(e: Entitlement, monitoredNow: number): string | null {
  if (e.monitorLimit === null) return null;
  if (e.monitorLimit === 0) return "Monitoring is part of the trial and paid plans. Choose a plan to monitor this asset.";
  if (monitoredNow >= e.monitorLimit) return `Your ${e.name} monitors ${e.monitorLimit} ${e.monitorLimit === 1 ? "asset" : "assets"}. Pause one, or choose a bigger plan.`;
  return null;
}

/** Why one more person cannot join, or null if they can. */
export function memberBlocked(e: Entitlement, membersNow: number): string | null {
  if (e.memberLimit === null || membersNow < e.memberLimit) return null;
  return `Your ${e.name} allows ${e.memberLimit} ${e.memberLimit === 1 ? "person" : "people"}. Choose a bigger plan to add more.`;
}

/** Whether the background monitor may keep checking this organisation's assets. */
export const monitorActive = (e: Entitlement): boolean => e.monitorLimit === null || e.monitorLimit > 0;

/**
 * What an edition costs this organisation. The server computes it; the browser
 * shows it. A year costs 10 months; Bash Cloud customers get their discount.
 */
export function quote(org: Org, code: string, cycle: "monthly" | "annual"): { ngn: number; usd: number; listNgn: number; listUsd: number; discount: number } | null {
  const ed = editionInfo(code);
  if (!ed || ed.ngn === null || ed.usd === null) return null;
  const months = cycle === "annual" ? 10 : 1;
  const discount = entitlement(org, false).discount;
  const cut = (n: number) => Math.round(n * months * (100 - discount)) / 100;
  return { ngn: Math.round(cut(ed.ngn)), usd: Math.round(cut(ed.usd) * 100) / 100, listNgn: ed.ngn * months, listUsd: ed.usd * months, discount };
}

/**
 * Switches an edition on for some periods. More time on the same edition adds
 * on to what is left; a different edition starts today. Returns the new end.
 */
export function extendPlan(orgId: string, code: string, cycle: "monthly" | "annual", periods: number, amount?: { ngn: number; usd: number }): string {
  const org = store.org(orgId);
  const ed = editionInfo(code);
  if (!org || !ed) throw new Error("No such organisation or edition.");
  const days = (cycle === "annual" ? 365 : 30) * periods;
  const from = org.plan?.edition === ed.code ? Math.max(Date.now(), Date.parse(org.plan.paidUntil)) : Date.now();
  const paidUntil = new Date(from + days * DAY).toISOString();
  store.updateOrg(org.id, (o) => { o.plan = { edition: ed.code as any, cycle, paidUntil, amount }; });
  return paidUntil;
}

/** Starts the 14-day trial for a new person's organisation, if they never had one. */
export function startExternalTrial(org: Org, email: string): boolean {
  if (!store.grantTrial(emailIdentity(email), "external", org.id)) return false;
  const start = Date.now();
  store.updateOrg(org.id, (o) => { o.trial = { kind: "external", startedAt: new Date(start).toISOString(), endsAt: new Date(start + TRIAL_DAYS.external * DAY).toISOString() }; });
  return true;
}

/**
 * Starts the 30-day Bash Cloud trial, once per person: their email and their
 * Bash Cloud account are both recorded, so neither a new Lucent Shield account
 * nor a new Bash Cloud account repeats it. A trial already running is
 * extended to 30 days from now, never shortened.
 */
export function startBashCloudTrial(org: Org, email: string, bashCloudSubject: string): boolean {
  const ids = [emailIdentity(email), `bashcloud:${bashCloudSubject}`];
  // Grant both, or treat it as already used if either was.
  const fresh = ids.map((id) => store.grantTrial(id, "bashcloud", org.id));
  if (!fresh.every(Boolean)) return false;
  const start = Date.now();
  const ends = Math.max(start + TRIAL_DAYS.bashcloud * DAY, org.trial ? Date.parse(org.trial.endsAt) : 0);
  store.updateOrg(org.id, (o) => { o.trial = { kind: "bashcloud", startedAt: new Date(start).toISOString(), endsAt: new Date(ends).toISOString() }; });
  return true;
}

/** What the browser is told about the organisation's plan. */
export function planView(org: Org, platformAdmin: boolean, monitoredNow: number, membersNow: number) {
  const e = entitlement(org, platformAdmin);
  return {
    ...e,
    monitored: monitoredNow,
    members: membersNow,
    trialDays: TRIAL_DAYS,
    bashCloudDiscount: bashCloudDiscount(),
    community: COMMUNITY,
    editions: editions().map((ed) => ({ ...ed, monthly: quote(org, ed.code, "monthly"), annual: quote(org, ed.code, "annual") })),
    payments: false,
    contact: (process.env.LUCENT_CONTACT_EMAIL ?? "").trim() || "saleem@bashcloud.io",
  };
}

/**
 * Does Bash Cloud host this address? With LUCENT_BASHCLOUD_URL set, Bash Cloud
 * itself is asked (it answers only for its own apps and verified custom
 * domains). Without it, the site's last scan is used: Bash Cloud's shield
 * marks every response it serves.
 */
export async function hostedOnBashCloud(host: string, shieldedInScan: boolean): Promise<boolean> {
  const base = (process.env.LUCENT_BASHCLOUD_URL ?? "").trim().replace(/\/+$/, "");
  if (!base) return shieldedInScan;
  try {
    const r = await fetch(`${base}/api/public/hosted?host=${encodeURIComponent(host)}`, { signal: AbortSignal.timeout(5000) });
    if (!r.ok) return false;
    const d = (await r.json()) as { hosted?: boolean };
    return d.hosted === true;
  } catch {
    return false;
  }
}
