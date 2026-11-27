/**
 * Google Cloud: a read-only review of one project's security settings.
 *
 * Lucent Shield signs in as a service account the customer creates with only
 * the Viewer and Security Reviewer roles, using its JSON key to sign a token
 * request (RS256), asking only for the read-only scope. It never changes
 * anything. A check the account may not make is reported as not checked.
 */
import { createSign } from "node:crypto";
import type { Finding, ScanResult } from "../types.ts";

export interface GcpKey { client_email: string; private_key: string; project_id: string; token_uri?: string }
/** No key at all: Lucent Shield's signed token, exchanged through the customer's workload identity pool, then a short-lived token for their read-only service account. */
export interface GcpFederated { federated: true; project_id: string; provider: string; serviceAccount: string; assertion: (audience: string) => string }
export type GcpAuth = GcpKey | GcpFederated;
export const PROVIDER = /^projects\/\d{1,20}\/locations\/global\/workloadIdentityPools\/[a-z0-9-]{4,32}\/providers\/[a-z0-9-]{4,32}$/;
type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

export class GcpError extends Error {
  constructor(public code: string, message: string, public status: number) { super(message); }
}
const SENSITIVE_PORTS: Record<number, string> = { 22: "SSH", 3389: "Remote Desktop", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 2375: "Docker API", 23: "Telnet", 445: "SMB" };
const DAY = 86_400_000;
const b64 = (v: object | Buffer) => (Buffer.isBuffer(v) ? v : Buffer.from(JSON.stringify(v))).toString("base64url");

export function parseKey(text: unknown): GcpKey | string {
  let k: any;
  try { k = typeof text === "string" ? JSON.parse(text) : text; } catch { return "Paste the whole JSON key file, as downloaded from Google Cloud."; }
  if (k?.type !== "service_account" || !/@[\w-]+\.iam\.gserviceaccount\.com$/.test(String(k.client_email ?? "")) || !String(k.private_key ?? "").includes("PRIVATE KEY") || !/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(String(k.project_id ?? ""))) return "That is not a service account key. In IAM, Service accounts, open the account, Keys, Add key, JSON, and paste the whole file.";
  return { client_email: k.client_email, private_key: k.private_key, project_id: k.project_id };
}

export class Gcp {
  calls = 0;
  private token = "";
  /** A test endpoint replaces every Google host: https://x.googleapis.com/p becomes <endpoint>/__gcp/x.googleapis.com/p. */
  constructor(private key: GcpAuth, private fetcher: Fetch = fetch, private endpoint = (process.env.LUCENT_GCP_ENDPOINT ?? "").trim().replace(/\/+$/, "")) {}
  url(u: string): string { return this.endpoint ? u.replace(/^https:\/\//, `${this.endpoint}/__gcp/`) : u; }

  private async post(u: string, body: string, type: string, auth?: string): Promise<any> {
    let r: Response;
    try { r = await this.fetcher(this.url(u), { method: "POST", headers: { "content-type": type, ...(auth ? { authorization: `Bearer ${auth}` } : {}) }, body, signal: AbortSignal.timeout(20_000) }); }
    catch (e) { throw new GcpError("Network", `Could not reach Google (${e instanceof Error ? e.message : String(e)}).`, 0); }
    const j: any = await r.json().catch(() => ({}));
    if (!r.ok) throw new GcpError(String(j.error?.status ?? j.error ?? "SignInFailed"), String(j.error?.message ?? j.error_description ?? `Google answered ${r.status}.`).slice(0, 300), r.status);
    return j;
  }
  async signIn(): Promise<string> {
    if ("federated" in this.key) {
      const k = this.key;
      const audience = `//iam.googleapis.com/${k.provider}`;
      const sts = await this.post("https://sts.googleapis.com/v1/token", JSON.stringify({ grantType: "urn:ietf:params:oauth:grant-type:token-exchange", audience, scope: "https://www.googleapis.com/auth/cloud-platform", requestedTokenType: "urn:ietf:params:oauth:token-type:access_token", subjectToken: k.assertion(`https:${audience}`), subjectTokenType: "urn:ietf:params:oauth:token-type:jwt" }), "application/json");
      const sa = await this.post(`https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${encodeURIComponent(k.serviceAccount)}:generateAccessToken`, JSON.stringify({ scope: ["https://www.googleapis.com/auth/cloud-platform.read-only"], lifetime: "3600s" }), "application/json", sts.access_token);
      if (!sa.accessToken) throw new GcpError("SignInFailed", "Google did not return a token for the service account.", 0);
      return (this.token = sa.accessToken);
    }
    const now = Math.floor(Date.now() / 1000);
    const key = this.key as GcpKey;
    const claims = { iss: key.client_email, scope: "https://www.googleapis.com/auth/cloud-platform.read-only", aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600 };
    const unsigned = `${b64({ alg: "RS256", typ: "JWT" })}.${b64(claims)}`;
    let sig: Buffer;
    try { sig = createSign("RSA-SHA256").update(unsigned).sign(key.private_key); } catch { throw new GcpError("BadKey", "The private key in this file could not be read.", 0); }
    let r: Response;
    try { r = await this.fetcher(this.url("https://oauth2.googleapis.com/token"), { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: `${unsigned}.${b64(sig)}` }).toString(), signal: AbortSignal.timeout(20_000) }); }
    catch (e) { throw new GcpError("Network", `Could not reach Google sign-in (${e instanceof Error ? e.message : String(e)}).`, 0); }
    const j: any = await r.json().catch(() => ({}));
    if (!r.ok || !j.access_token) throw new GcpError(String(j.error ?? "SignInFailed"), String(j.error_description ?? "Google did not accept this key."), r.status);
    this.token = j.access_token;
    return this.token;
  }
  async call(method: "GET" | "POST", u: string, body?: object): Promise<any> {
    if (++this.calls > 2000) throw new GcpError("TooManyCalls", "Stopped after 2,000 requests to keep the assessment bounded.", 0);
    if (!this.token) await this.signIn();
    let r: Response;
    try { r = await this.fetcher(this.url(u), { method, headers: { authorization: `Bearer ${this.token}`, ...(body ? { "content-type": "application/json" } : {}) }, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(20_000) }); }
    catch (e) { throw new GcpError("Network", `Could not reach Google Cloud (${e instanceof Error ? e.message : String(e)}).`, 0); }
    const j: any = await r.json().catch(() => ({}));
    if (!r.ok) throw new GcpError(String(j.error?.status ?? j.error?.code ?? "Error"), String(j.error?.message ?? `Google Cloud answered ${r.status}.`).slice(0, 300), r.status);
    return j;
  }
  /** GET every page (pageToken), up to 20. */
  async list(u: string, field: string): Promise<any[]> {
    const out: any[] = [];
    let token = "";
    for (let i = 0; i < 20; i++) {
      const j = await this.call("GET", token ? `${u}${u.includes("?") ? "&" : "?"}pageToken=${encodeURIComponent(token)}` : u);
      out.push(...(j[field] ?? []));
      token = j.nextPageToken ?? "";
      if (!token) break;
    }
    return out;
  }
}

const covers = (spec: string, port: number) => (spec.includes("-") ? +spec.split("-")[0] <= port && port <= +spec.split("-")[1] : +spec === port);

export async function scanGcp(key: GcpAuth, opts: { fetcher?: Fetch } = {}): Promise<ScanResult & { inventory: Record<string, number> }> {
  const startedAt = new Date().toISOString();
  const g = new Gcp(key, opts.fetcher);
  await g.signIn();
  const p = encodeURIComponent(key.project_id);
  const target = `gcp:${key.project_id}`;
  const findings: Finding[] = [];
  const inventory: Record<string, number> = { firewallRules: 0, buckets: 0, serviceAccounts: 0, sqlInstances: 0 };
  const add = (f: Omit<Finding, "category">) => findings.push({ category: "cloud", ...f });
  const denied: string[] = [];
  const step = async (what: string, fn: () => Promise<void>) => {
    try { await fn(); }
    catch (e) {
      if (e instanceof GcpError && (e.status === 403 || e.code === "PERMISSION_DENIED")) denied.push(what);
      else if (e instanceof GcpError && e.status === 404 && /not been used|disabled|SERVICE_DISABLED/i.test(e.message)) { /* the API is not turned on: nothing of that kind exists */ }
      else add({ rule: "cloud.gcp.check-failed", severity: "info", title: `Could not check ${what}`, detail: `Google Cloud answered: ${e instanceof Error ? e.message : String(e)}`, remediation: "Assess again later." });
    }
  };

  await step("the project's IAM policy", async () => {
    const pol = await g.call("POST", `https://cloudresourcemanager.googleapis.com/v1/projects/${p}:getIamPolicy`, {});
    for (const b of pol.bindings ?? []) {
      const members: string[] = b.members ?? [];
      const open = members.filter((m) => m === "allUsers" || m === "allAuthenticatedUsers");
      if (open.length) add({ rule: "cloud.gcp.project-public-role", severity: "critical", location: target, evidence: `${b.role}: ${open.join(", ")}`, title: `Anyone on the internet has ${b.role} on the project`, detail: "A project-level role is granted to all users, so anyone can use it.", remediation: `Remove ${open.join(" and ")} from ${b.role} in the project's IAM page.` });
      if (b.role === "roles/owner" || b.role === "roles/editor") {
        const sas = members.filter((m) => m.startsWith("serviceAccount:"));
        if (sas.length) add({ rule: "cloud.gcp.service-account-broad-role", severity: "medium", location: target, evidence: `${b.role}: ${sas.slice(0, 4).map((m) => m.slice(15)).join(", ")}${sas.length > 4 ? ", …" : ""}`, title: `${sas.length} service ${sas.length === 1 ? "account has" : "accounts have"} ${b.role === "roles/owner" ? "Owner" : "Editor"} on the whole project`, detail: "Programs running as these accounts can change almost anything in the project. If one is compromised, so is the project. The default Compute Engine account gets Editor unless it was removed.", remediation: "Give each service account only the roles its job needs, and remove Editor from the default Compute Engine service account." });
        const personal = members.filter((m) => /^user:.+@(gmail|yahoo|outlook|hotmail)\.com$/i.test(m));
        if (personal.length && b.role === "roles/owner") add({ rule: "cloud.gcp.personal-owner", severity: "low", location: target, evidence: personal.map((m) => m.slice(5)).join(", "), title: "A personal email address owns the project", detail: "If that person leaves, or their personal account is taken over, the project goes with it.", remediation: "Make organisation accounts the owners, and remove personal ones." });
      }
    }
    if (!(pol.auditConfigs ?? []).length) add({ rule: "cloud.gcp.no-data-access-logs", severity: "low", location: target, title: "Data Access audit logs are off", detail: "Google Cloud always records changes to settings, but not who read or wrote data, unless Data Access logs are turned on.", remediation: "In IAM, Audit Logs, turn on Data Read and Data Write logs at least for Cloud Storage and Cloud SQL." });
  });

  await step("firewall rules", async () => {
    for (const f of await g.list(`https://compute.googleapis.com/compute/v1/projects/${p}/global/firewalls`, "items")) {
      inventory.firewallRules++;
      if (f.disabled || f.direction !== "INGRESS") continue;
      if (!(f.sourceRanges ?? []).some((r: string) => r === "0.0.0.0/0" || r === "::/0")) continue;
      const loc = `${key.project_id}/${f.network ? String(f.network).split("/").pop() + "/" : ""}${f.name}`;
      const allowed: any[] = f.allowed ?? [];
      if (allowed.some((a) => a.IPProtocol === "all" || ((a.IPProtocol === "tcp" || a.IPProtocol === "udp") && !(a.ports ?? []).length))) { add({ rule: "cloud.gcp.firewall-open-all", severity: "high", location: loc, title: `Firewall rule ${f.name} allows every port from the internet`, detail: "Any address can reach every port of the machines this rule applies to.", remediation: "Limit the rule to the ports that are needed, from the addresses that need them." }); continue; }
      const ports: string[] = allowed.flatMap((a) => a.ports ?? []);
      const exposed = Object.entries(SENSITIVE_PORTS).filter(([port]) => ports.some((s) => covers(s, +port)));
      if (exposed.length) add({ rule: "cloud.gcp.firewall-open-admin-port", severity: "high", location: loc, evidence: `${ports.join(", ")} from ${(f.sourceRanges ?? []).join(", ")}`, title: `${exposed.map(([, n]) => n).slice(0, 3).join(", ")} open to the internet by ${f.name}`, detail: "Remote administration and database ports open to every address are found by scanners within minutes and attacked.", remediation: "Use Identity-Aware Proxy for SSH and RDP, and allow database ports only from your own networks." });
    }
  });

  await step("storage buckets", async () => {
    for (const b of await g.list(`https://storage.googleapis.com/storage/v1/b?project=${p}`, "items")) {
      inventory.buckets++;
      const loc = `gs://${b.name}`;
      let publicFound = false;
      await step(`bucket ${b.name}'s access`, async () => {
        const pol = await g.call("GET", `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(b.name)}/iam`);
        const open = (pol.bindings ?? []).filter((x: any) => (x.members ?? []).some((m: string) => m === "allUsers" || m === "allAuthenticatedUsers"));
        if (open.length) { publicFound = true; add({ rule: "cloud.gcp.bucket-public", severity: "critical", location: loc, evidence: open.map((x: any) => x.role).join(", "), title: `Bucket ${b.name} is public`, detail: "Its access policy grants a role to all users, so anyone on the internet can use it.", remediation: "Remove allUsers and allAuthenticatedUsers from the bucket's permissions, and turn on public access prevention unless it must be public." }); }
      });
      if (!publicFound && b.iamConfiguration?.publicAccessPrevention !== "enforced") add({ rule: "cloud.gcp.bucket-no-public-prevention", severity: "low", location: loc, title: `Bucket ${b.name} can be made public by mistake`, detail: "Public access prevention is not enforced, so one permission change can expose it.", remediation: "Set public access prevention to Enforced on the bucket (or for the whole organisation)." });
      if (b.iamConfiguration?.uniformBucketLevelAccess?.enabled === false) add({ rule: "cloud.gcp.bucket-acls", severity: "low", location: loc, title: `Bucket ${b.name} still uses per-object access lists`, detail: "Fine-grained ACLs make it hard to know who can read each file.", remediation: "Turn on uniform bucket-level access." });
    }
  });

  await step("service account keys", async () => {
    for (const sa of await g.list(`https://iam.googleapis.com/v1/projects/${p}/serviceAccounts`, "accounts")) {
      inventory.serviceAccounts++;
      await step(`keys of ${sa.email}`, async () => {
        const keys = (await g.call("GET", `https://iam.googleapis.com/v1/projects/${p}/serviceAccounts/${encodeURIComponent(sa.email)}/keys?keyTypes=USER_MANAGED`)).keys ?? [];
        for (const k of keys) {
          const age = (Date.now() - Date.parse(k.validAfterTime)) / DAY;
          if (age > 90 && !k.disabled) add({ rule: "cloud.gcp.old-key", severity: "medium", location: sa.email, evidence: `key ${String(k.name).split("/").pop()?.slice(0, 8)}… created ${String(k.validAfterTime).slice(0, 10)}`, title: `${sa.email} has a key older than 90 days`, detail: `A downloadable key ${Math.floor(age)} days old. Keys like this are a common way into Google Cloud when they leak.`, remediation: "Replace it, or better, stop using downloaded keys (use workload identity), then delete the old key." });
        }
      });
    }
  });

  await step("Cloud SQL instances", async () => {
    for (const i of await g.list(`https://sqladmin.googleapis.com/v1/projects/${p}/instances`, "items")) {
      inventory.sqlInstances++;
      const ip = i.settings?.ipConfiguration ?? {};
      const open = (ip.authorizedNetworks ?? []).filter((n: any) => n.value === "0.0.0.0/0");
      if (ip.ipv4Enabled !== false && open.length) add({ rule: "cloud.gcp.sql-open-internet", severity: "critical", location: `${key.project_id}/${i.name}`, evidence: "authorized network 0.0.0.0/0", title: `Cloud SQL ${i.name} accepts connections from the whole internet`, detail: "Its public IP accepts every address, so the database is protected by its password alone.", remediation: "Remove 0.0.0.0/0, use the Cloud SQL Auth Proxy or private IP." });
      if (ip.ipv4Enabled !== false && ip.requireSsl !== true && !["ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"].includes(ip.sslMode)) add({ rule: "cloud.gcp.sql-no-ssl", severity: "medium", location: `${key.project_id}/${i.name}`, title: `Cloud SQL ${i.name} accepts unencrypted connections`, detail: "Connections to its public IP may send data and passwords without encryption.", remediation: "Set SSL mode to \"Allow only SSL connections\" (or require client certificates)." });
    }
  });

  if (denied.length) add({ rule: "cloud.gcp.not-permitted", severity: "info", location: target, title: `${denied.length} ${denied.length === 1 ? "check was" : "checks were"} not allowed`, evidence: denied.slice(0, 12).join("; "), detail: "The service account Lucent Shield uses cannot read these, so they were not checked. They are not counted as passed.", remediation: "Give the service account the Viewer and Security Reviewer roles on the project." });
  add({ rule: "scan.coverage", severity: "info", location: target, title: "What was checked", detail: `${inventory.firewallRules} firewall rules, ${inventory.buckets} buckets, ${inventory.serviceAccounts} service accounts and ${inventory.sqlInstances} Cloud SQL instances, with ${g.calls} read-only requests.`, remediation: "Nothing to do." });
  return { tool: "Lucent Shield", version: "", target, mode: "cloud", startedAt, finishedAt: new Date().toISOString(), filesScanned: 0, findings, inventory };
}
