import { test } from "node:test";
import assert from "node:assert/strict";
import { parseKev, markExploited, resetKev, cvesIn } from "../src/kev.ts";
import { sortFindings, type Finding } from "../src/types.ts";

const KEV_JSON = {
  vulnerabilities: [
    { cveID: "CVE-2025-55182", dateAdded: "2025-12-05", vulnerabilityName: "React Server Components RCE", knownRansomwareCampaignUse: "Unknown" },
    { cveID: "CVE-2023-34362", dateAdded: "2023-06-02", vulnerabilityName: "MOVEit SQL injection", knownRansomwareCampaignUse: "Known" },
    { cveID: "not-a-cve" },
  ],
};
const ok = (body: unknown) => async () => new Response(JSON.stringify(body), { status: 200 });

const dep = (title: string, cves?: string[], severity: Finding["severity"] = "medium"): Finding => ({
  rule: "dependency.known-vuln", severity, category: "dependency", title, detail: "details", remediation: "Upgrade.", ...(cves ? { cves } : {}),
});

test("parses CISA's list and skips malformed rows", () => {
  const kev = parseKev(KEV_JSON);
  assert.equal(kev.size, 2);
  assert.equal(kev.get("CVE-2023-34362")?.ransomware, true);
  assert.equal(kev.get("CVE-2025-55182")?.ransomware, false);
});

test("finds CVE ids in text", () => {
  assert.deepEqual(cvesIn("cve-2025-55182: bad; CVE-2025-55182 again, CVE-2024-3400"), ["CVE-2025-55182", "CVE-2024-3400"]);
});

test("labels actively exploited findings, raises them to at least high and sorts them first", async () => {
  resetKev();
  const out = await markExploited([
    dep("lodash@4.17.20 has 1 known vulnerability", ["CVE-2021-23337"], "critical"),
    dep("next@15.1.0 has 1 known vulnerability", ["CVE-2025-55182"], "medium"),
    { rule: "web.exposed-file", severity: "low", category: "web", title: "Exposed file", detail: "No CVE here.", remediation: "Remove it." },
  ], ok(KEV_JSON));
  const hit = out.find((f) => f.exploited)!;
  assert.ok(hit, "the React2Shell finding is labelled");
  assert.equal(hit.severity, "high");
  assert.match(hit.title, /^Being attacked now: next@15\.1\.0/);
  assert.match(hit.remediation, /^Fix this first\./);
  assert.deepEqual(hit.exploited, { cves: ["CVE-2025-55182"], ransomware: false });
  assert.equal(out.filter((f) => f.exploited).length, 1, "a CVE that is not on the list is not labelled");
  assert.equal(sortFindings(out)[0], hit, "exploited comes before a plain critical");
});

test("mentions ransomware use and reads CVEs from the text when none are listed", async () => {
  resetKev();
  const [f] = await markExploited([dep("Old MOVEit Transfer", undefined, "high")].map((x) => ({ ...x, detail: "CVE-2023-34362 lets attackers read data." })), ok(KEV_JSON));
  assert.equal(f.exploited?.ransomware, true);
  assert.match(f.detail, /ransomware/);
});

test("if the list cannot be fetched, findings are left as they were (never a failed scan)", async () => {
  resetKev();
  const before = [dep("next@15.1.0 has 1 known vulnerability", ["CVE-2025-55182"])];
  const out = await markExploited(before, async () => { throw new Error("offline"); });
  assert.equal(out[0].exploited, undefined);
  assert.equal(out[0].severity, "medium");
  resetKev();
});

test("findings with no CVE never trigger a download", async () => {
  resetKev();
  let calls = 0;
  await markExploited([{ rule: "web.no-https", severity: "high", category: "web", title: "No HTTPS", detail: "Plain HTTP.", remediation: "Turn on HTTPS." }], async () => { calls++; return new Response("{}"); });
  assert.equal(calls, 0);
});
