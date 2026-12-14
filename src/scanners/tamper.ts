// Website tamper watch. Two of the biggest attacks of 2025 worked by quietly changing a
// website's scripts: a $1.46 billion theft through altered JavaScript, and a 563% rise in
// fake "verify you are human" pages that trick visitors into running commands (ClickFix).
//
// From the page Lucent Shield already downloads in a web scan (no extra requests):
//   1. it looks for the shapes these injected scripts leave behind, every scan;
//   2. it lists which outside websites the page loads scripts from, and when monitoring
//      re-scans, reports any outside script source that was not there before.

import type { Finding } from "../types.ts";

/** Patterns injected attack scripts leave in a page. Each is checked in the HTML and its inline scripts. */
const INJECTED: [RegExp, string, string][] = [
  [/navigator\.clipboard\.writeText\s*\([\s\S]{0,600}?(powershell|pwsh|mshta|cmd(\.exe)?\s+\/c|\biex\b|invoke-expression|bitsadmin|rundll32|certutil|curl\s+-|wget\s+)/i,
    "Fake check that copies a command for the visitor to run (ClickFix)",
    "The page copies a system command to the visitor's clipboard, the trick behind fake \"verify you are human\" pages that get people to install malware themselves."],
  [/(press|hold)\s+(the\s+)?(windows|win)\s*(key|button)?\s*(\+|and)\s*r\b[\s\S]{0,400}?(ctrl\s*\+\s*v|paste)/i,
    "Instructions to open Run and paste a command (ClickFix)",
    "The page tells visitors to press Windows + R and paste something. Real sites never ask this; it is how fake CAPTCHA pages make people run malware."],
  [/\beval\s*\(\s*(atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(|document\.write\s*\(\s*(unescape|atob)\s*\(|new\s+Function\s*\(\s*atob\s*\(/i,
    "Hidden code that decodes and runs itself",
    "A script decodes a hidden string and runs it. Injected skimmers and malware loaders hide this way; normal site code almost never does."],
  [/\b(coinhive|coin-hive|cryptonight|webminepool|minero\.cc|cryptoloot|deepminer)\b/i,
    "Cryptocurrency miner in the page",
    "The page loads a crypto miner that uses visitors' devices to mine money for someone else."],
];

const SCRIPT_TAG = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
const SRC = /\bsrc\s*=\s*["']?([^"'\s>]+)/i;

/** The domain a host belongs to, roughly: example.com for www.cdn.example.com (and example.com.ng). */
export function siteOf(host: string): string {
  const parts = host.toLowerCase().replace(/\.$/, "").split(".");
  const two = /^(com|co|org|net|gov|edu|ac|sch|mil|ltd|plc)$/.test(parts[parts.length - 2] ?? "") && (parts[parts.length - 1] ?? "").length === 2;
  return parts.slice(two ? -3 : -2).join(".");
}

/** Injected-script findings for a page, and the outside hosts it loads scripts from. */
export function inspectPage(html: string, pageUrl: URL): { findings: Finding[]; outside: string[] } {
  const findings: Finding[] = [];
  const outside = new Set<string>();
  const inline: string[] = [];
  for (const m of html.matchAll(SCRIPT_TAG)) {
    const src = SRC.exec(m[1])?.[1];
    if (src) {
      try {
        const u = new URL(src, pageUrl);
        if (/^https?:$/.test(u.protocol) && siteOf(u.hostname) !== siteOf(pageUrl.hostname)) outside.add(u.hostname.toLowerCase());
      } catch { /* not a usable address */ }
    } else inline.push(m[2]);
  }
  const hay = `${html}\n${inline.join("\n")}`;
  for (const [re, title, detail] of INJECTED) {
    const hit = re.exec(hay);
    if (!hit) continue;
    findings.push({
      rule: "web.injected-script", severity: "critical", category: "web", location: pageUrl.href,
      title: `Possible injected script: ${title}`,
      evidence: hit[0].replace(/\s+/g, " ").slice(0, 120),
      detail: `${detail} If you did not put this here, attackers have changed your site.`,
      remediation: "Find where it comes from (your code, a plugin, a theme, an outside script) and remove it. Change your hosting, admin and deploy passwords, check who can push code, and scan again.",
    });
  }
  return { findings, outside: [...outside].sort() };
}

const INVENTORY = "web.script-sources";
const NEW_SOURCE = "web.new-script-source";
const KEEP_MS = 7 * 24 * 60 * 60_000;

/** The inventory finding a scan records (information only, never counted as a problem). */
export function inventoryFinding(pageUrl: URL, outside: string[]): Finding {
  return {
    rule: INVENTORY, severity: "info", category: "web", location: pageUrl.href,
    title: outside.length ? `The page loads scripts from ${outside.length} outside site${outside.length === 1 ? "" : "s"}` : "The page loads scripts only from its own site",
    evidence: JSON.stringify({ hosts: outside.slice(0, 60) }),
    detail: outside.length ? `Outside script sources: ${outside.slice(0, 12).join(", ")}${outside.length > 12 ? ", and more" : ""}. Lucent Shield watches this list and warns you when a new one appears.` : "Lucent Shield watches this and warns you if an outside script appears.",
    remediation: "Nothing to do. Every outside script can read what visitors type on your pages, so keep this list short.",
  };
}

/**
 * Compares this scan's outside script sources with the last scan's. A source that was not
 * there before is reported as high for a week (so it is seen, then becomes the new normal).
 * The very first scan is the baseline and reports nothing new.
 */
export function compareScripts(previous: Finding[] | undefined, current: Finding[], now = Date.now()): Finding[] {
  const inv = current.find((f) => f.rule === INVENTORY);
  const before = previous?.find((f) => f.rule === INVENTORY);
  if (!inv || !before) return current;
  const hosts = (f: Finding): string[] => { try { return JSON.parse(f.evidence ?? "{}").hosts ?? []; } catch { return []; } };
  const known = new Set(hosts(before)), nowHosts = hosts(inv);
  // Carry forward last scan's warnings for sources still present and less than a week old.
  const carried = (previous ?? []).filter((f) => f.rule === NEW_SOURCE).map((f) => {
    try { const e = JSON.parse(f.evidence ?? "{}"); return { host: String(e.host), since: Date.parse(e.since) }; } catch { return null; }
  }).filter((x): x is { host: string; since: number } => !!x && nowHosts.includes(x.host) && now - x.since < KEEP_MS);
  const fresh = nowHosts.filter((h) => !known.has(h) && !carried.some((c) => c.host === h)).map((host) => ({ host, since: now }));
  const out = [...current];
  for (const { host, since } of [...carried, ...fresh]) {
    out.push({
      rule: NEW_SOURCE, severity: "high", category: "web", location: inv.location,
      title: `New outside script on your site: ${host}`,
      evidence: JSON.stringify({ host, since: new Date(since).toISOString() }),
      detail: `Since the last check, the page started loading a script from ${host}. Scripts can read everything visitors type, including passwords and card numbers. Attackers who break into a site often add one.`,
      remediation: `If you or your developer added ${host} on purpose (analytics, chat, payments), nothing to do: this warning clears by itself after a week. If not, remove it, change your hosting and deploy passwords, and scan again.`,
    });
  }
  return out;
}
