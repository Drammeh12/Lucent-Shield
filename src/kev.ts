// "Being attacked now": the US Cybersecurity and Infrastructure Security Agency
// (CISA) keeps the Known Exploited Vulnerabilities (KEV) catalogue, the official
// list of flaws that attackers are actively using. A finding whose CVE is on it
// is labelled and sorted first, because it is not a theory: someone is using it.
//
// The list is public and free. It is downloaded at most every 12 hours and kept
// in memory. LUCENT_KEV_URL points at an internal mirror; a sovereign
// installation (LUCENT_SOVEREIGN=1) without a mirror makes no outside call and
// simply shows no labels. Any failure means "no labels", never a failed scan.

export const KEV_PUBLIC_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const REFRESH_MS = 12 * 60 * 60 * 1000;
const RETRY_MS = 30 * 60 * 1000;

export interface KevEntry { cve: string; dateAdded: string; name: string; ransomware: boolean }
export type Kev = Map<string, KevEntry>;

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

export function kevUrl(): string {
  const set = (process.env.LUCENT_KEV_URL ?? "").trim();
  if (set) return set;
  return (process.env.LUCENT_SOVEREIGN ?? "").trim() === "1" ? "" : KEV_PUBLIC_URL;
}

/** Turns CISA's JSON into a lookup by CVE id. Anything malformed is skipped. */
export function parseKev(json: any): Kev {
  const out: Kev = new Map();
  for (const v of Array.isArray(json?.vulnerabilities) ? json.vulnerabilities : []) {
    const cve = String(v?.cveID ?? "").trim().toUpperCase();
    if (!/^CVE-\d{4}-\d{4,}$/.test(cve)) continue;
    out.set(cve, {
      cve,
      dateAdded: String(v?.dateAdded ?? ""),
      name: String(v?.vulnerabilityName ?? "").slice(0, 160),
      ransomware: String(v?.knownRansomwareCampaignUse ?? "").toLowerCase() === "known",
    });
  }
  return out;
}

let cache: Kev | null = null;
let loadedAt = 0;
let failedAt = 0;
let inflight: Promise<Kev> | null = null;

/** The current list (possibly empty). Never throws. */
export async function loadKev(fetcher: Fetch = fetch): Promise<Kev> {
  const now = Date.now();
  if (cache && now - loadedAt < REFRESH_MS) return cache;
  if (!cache && failedAt && now - failedAt < RETRY_MS) return new Map();
  const url = kevUrl();
  if (!url) return cache ?? new Map();
  if (inflight) return inflight;
  inflight = (async () => {
    try {
      const r = await fetcher(url, { signal: AbortSignal.timeout(20_000) });
      if (!r.ok) throw new Error(`KEV responded ${r.status}`);
      const parsed = parseKev(await r.json());
      if (!parsed.size) throw new Error("KEV list was empty");
      cache = parsed; loadedAt = Date.now(); failedAt = 0;
      return cache;
    } catch {
      failedAt = Date.now();
      return cache ?? new Map();
    } finally {
      inflight = null;
    }
  })();
  return inflight;
}

/** For tests: forget the cached list. */
export function resetKev(): void { cache = null; loadedAt = 0; failedAt = 0; inflight = null; }

/** The CVE ids in a piece of text (titles, details, evidence). */
export function cvesIn(text: string): string[] {
  return [...new Set((text.toUpperCase().match(/CVE-\d{4}-\d{4,}/g) ?? []))];
}

import type { Finding } from "./types.ts";

/**
 * Labels findings whose CVE is being actively exploited. Such a finding is never
 * left below "high", its title says so, and the fix-first advice comes first.
 */
export async function markExploited(findings: Finding[], fetcher: Fetch = fetch): Promise<Finding[]> {
  const withCves = findings.map((f) => ({ f, cves: [...new Set([...(f.cves ?? []), ...cvesIn(`${f.title} ${f.detail} ${f.evidence ?? ""}`)])] }));
  if (!withCves.some((x) => x.cves.length)) return findings;
  const kev = await loadKev(fetcher);
  if (!kev.size) return findings.map((f, i) => (withCves[i].cves.length ? { ...f, cves: withCves[i].cves } : f));
  return withCves.map(({ f, cves }) => {
    if (!cves.length) return f;
    const hits = cves.filter((c) => kev.has(c));
    if (!hits.length) return { ...f, cves };
    const ransomware = hits.some((c) => kev.get(c)!.ransomware);
    return {
      ...f,
      cves,
      exploited: { cves: hits, ransomware },
      severity: f.severity === "critical" ? "critical" : "high",
      title: f.title.startsWith("Being attacked now") ? f.title : `Being attacked now: ${f.title}`,
      detail: `${hits.join(", ")} ${hits.length === 1 ? "is" : "are"} on CISA's list of flaws that attackers are actively using${ransomware ? ", including in ransomware attacks" : ""}. ${f.detail}`,
      remediation: `Fix this first. ${f.remediation}`,
    };
  });
}
