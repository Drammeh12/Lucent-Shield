/**
 * Microsoft Azure: a read-only review of one subscription's security settings.
 *
 * Lucent Shield signs in as a service principal (an app registration with a
 * client secret) that the customer gives only the Reader role on the
 * subscription, and reads Azure Resource Manager with GET requests. It never
 * changes anything. A check the principal may not make is reported as not
 * checked, never as passed.
 */
import type { Finding, ScanResult } from "../types.ts";

/** With a client secret, or with no secret at all: a signed token from Lucent Shield that the app registration trusts (federated credential). */
export interface AzureCredentials { tenantId: string; clientId: string; clientSecret?: string; assertion?: () => string }
type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

export class AzureError extends Error {
  constructor(public code: string, message: string, public status: number) { super(message); }
}
const DENIED = /AuthorizationFailed|Forbidden|LinkedAuthorizationFailed|InsufficientAccountPermissions/;
const SENSITIVE_PORTS: Record<number, string> = { 22: "SSH", 3389: "Remote Desktop", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 2375: "Docker API", 23: "Telnet", 445: "SMB", 5985: "WinRM", 5986: "WinRM" };
const OWNER_ROLE = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";

export class Azure {
  calls = 0;
  private token = "";
  constructor(private cred: AzureCredentials, private fetcher: Fetch = fetch,
    private login = (process.env.LUCENT_AZURE_LOGIN_ENDPOINT ?? "https://login.microsoftonline.com").replace(/\/+$/, ""),
    private arm = (process.env.LUCENT_AZURE_ENDPOINT ?? "https://management.azure.com").replace(/\/+$/, "")) {}

  async signIn(): Promise<void> {
    const body = new URLSearchParams({ grant_type: "client_credentials", client_id: this.cred.clientId, scope: "https://management.azure.com/.default" });
    if (this.cred.assertion) { body.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"); body.set("client_assertion", this.cred.assertion()); }
    else body.set("client_secret", this.cred.clientSecret ?? "");
    let r: Response;
    try { r = await this.fetcher(`${this.login}/${encodeURIComponent(this.cred.tenantId)}/oauth2/v2.0/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: body.toString(), signal: AbortSignal.timeout(20_000) }); }
    catch (e) { throw new AzureError("Network", `Could not reach Microsoft sign-in (${e instanceof Error ? e.message : String(e)}).`, 0); }
    const j: any = await r.json().catch(() => ({}));
    if (!r.ok || !j.access_token) throw new AzureError(String(j.error ?? "SignInFailed"), String(j.error_description ?? "Microsoft did not accept these credentials.").split("\n")[0].slice(0, 300), r.status);
    this.token = j.access_token;
  }

  /** GET from Resource Manager, following nextLink pages (up to 20). */
  async list(path: string, apiVersion: string): Promise<any[]> {
    let url: string | null = `${this.arm}${path}${path.includes("?") ? "&" : "?"}api-version=${apiVersion}`;
    const out: any[] = [];
    for (let page = 0; url && page < 20; page++) {
      const j = await this.get(url);
      out.push(...(j.value ?? []));
      url = j.nextLink ? (this.arm.startsWith("https://management.azure.com") ? j.nextLink : j.nextLink.replace(/^https:\/\/management\.azure\.com/, this.arm)) : null;
    }
    return out;
  }
  async get(url: string): Promise<any> {
    if (++this.calls > 2000) throw new AzureError("TooManyCalls", "Stopped after 2,000 requests to keep the assessment bounded.", 0);
    if (!this.token) await this.signIn();
    let r: Response;
    try { r = await this.fetcher(url, { headers: { authorization: `Bearer ${this.token}` }, signal: AbortSignal.timeout(20_000) }); }
    catch (e) { throw new AzureError("Network", `Could not reach Azure (${e instanceof Error ? e.message : String(e)}).`, 0); }
    const j: any = await r.json().catch(() => ({}));
    if (!r.ok) throw new AzureError(String(j.error?.code ?? "Error"), String(j.error?.message ?? `Azure answered ${r.status}.`).slice(0, 300), r.status);
    return j;
  }
}

export async function subscriptionsOf(cred: AzureCredentials, fetcher?: Fetch): Promise<{ id: string; name: string; tenantId: string }[]> {
  const az = new Azure(cred, fetcher);
  await az.signIn();
  return (await az.list("/subscriptions", "2020-01-01")).map((s) => ({ id: String(s.subscriptionId), name: String(s.displayName ?? s.subscriptionId), tenantId: String(s.tenantId ?? cred.tenantId) }));
}

const portsOf = (rule: any): string[] => [rule.destinationPortRange, ...(rule.destinationPortRanges ?? [])].filter(Boolean).map(String);
const covers = (range: string, port: number) => range === "*" || (range.includes("-") ? +range.split("-")[0] <= port && port <= +range.split("-")[1] : +range === port);
const fromInternet = (rule: any) => [rule.sourceAddressPrefix, ...(rule.sourceAddressPrefixes ?? [])].filter(Boolean).some((p: string) => ["*", "internet", "any", "0.0.0.0/0", "0.0.0.0", "::/0"].includes(String(p).toLowerCase()));
const nameOf = (id: string) => String(id).split("/").pop() ?? id;
const groupOf = (id: string) => /\/resourceGroups\/([^/]+)/i.exec(id)?.[1] ?? "";

export async function scanAzure(cred: AzureCredentials, subscriptionId: string, opts: { fetcher?: Fetch } = {}): Promise<ScanResult & { inventory: Record<string, number> }> {
  const startedAt = new Date().toISOString();
  const az = new Azure(cred, opts.fetcher);
  await az.signIn();
  const sub = `/subscriptions/${encodeURIComponent(subscriptionId)}`;
  const target = `azure:${subscriptionId}`;
  const findings: Finding[] = [];
  const inventory: Record<string, number> = { networkSecurityGroups: 0, storageAccounts: 0, sqlServers: 0, keyVaults: 0 };
  const add = (f: Omit<Finding, "category">) => findings.push({ category: "cloud", ...f });
  const denied: string[] = [];
  const step = async (what: string, fn: () => Promise<void>) => {
    try { await fn(); }
    catch (e) {
      if (e instanceof AzureError && (DENIED.test(e.code) || e.status === 403)) denied.push(what);
      else add({ rule: "cloud.azure.check-failed", severity: "info", title: `Could not check ${what}`, detail: `Azure answered: ${e instanceof Error ? e.message : String(e)}`, remediation: "Assess again later. If it keeps failing, check the app registration's secret has not expired." });
    }
  };

  await step("network security groups", async () => {
    for (const g of await az.list(`${sub}/providers/Microsoft.Network/networkSecurityGroups`, "2023-09-01")) {
      inventory.networkSecurityGroups++;
      for (const r of g.properties?.securityRules ?? []) {
        const p = r.properties ?? {};
        if (p.direction !== "Inbound" || p.access !== "Allow" || !fromInternet(p)) continue;
        const loc = `${groupOf(g.id)}/${g.name}/${r.name}`;
        const ports = portsOf(p);
        if (ports.includes("*")) { add({ rule: "cloud.azure.nsg-open-all", severity: "high", location: loc, title: `Network security group ${g.name} allows every port from the internet`, detail: `Rule ${r.name} lets any address reach every port of what this group protects.`, remediation: "Narrow the rule to the ports that are needed, from the addresses that need them." }); continue; }
        const exposed = Object.entries(SENSITIVE_PORTS).filter(([port]) => ports.some((x) => covers(x, +port)));
        if (exposed.length) add({ rule: "cloud.azure.nsg-open-admin-port", severity: "high", location: loc, evidence: `${p.protocol ?? "*"} ${ports.join(", ")} from ${p.sourceAddressPrefix ?? (p.sourceAddressPrefixes ?? []).join(", ")}`, title: `${exposed.map(([, n]) => n).slice(0, 3).join(", ")} open to the internet in ${g.name}`, detail: "Remote administration and database ports open to every address are found by scanners within minutes and attacked with password guessing and known exploits.", remediation: "Use Azure Bastion or just-in-time access for administration, and allow database ports only from your own networks." });
      }
    }
  });

  await step("storage accounts", async () => {
    for (const s of await az.list(`${sub}/providers/Microsoft.Storage/storageAccounts`, "2023-01-01")) {
      inventory.storageAccounts++;
      const p = s.properties ?? {}, loc = `${groupOf(s.id)}/${s.name}`;
      if (p.allowBlobPublicAccess === true) add({ rule: "cloud.azure.storage-public-access", severity: "high", location: loc, title: `Storage account ${s.name} lets containers be made public`, detail: "Anonymous public access is allowed, so one container setting can expose its files to the whole internet.", remediation: "Set \"Allow Blob anonymous access\" to Disabled on the account unless it must serve public files." });
      if (p.supportsHttpsTrafficOnly === false) add({ rule: "cloud.azure.storage-http", severity: "medium", location: loc, title: `Storage account ${s.name} accepts unencrypted HTTP`, detail: "Data and access keys can travel without encryption.", remediation: "Turn on \"Secure transfer required\"." });
      if (p.minimumTlsVersion && p.minimumTlsVersion !== "TLS1_2" && p.minimumTlsVersion !== "TLS1_3") add({ rule: "cloud.azure.storage-old-tls", severity: "low", location: loc, evidence: p.minimumTlsVersion, title: `Storage account ${s.name} accepts old TLS versions`, detail: "TLS 1.0 and 1.1 have known weaknesses.", remediation: "Set the minimum TLS version to 1.2." });
    }
  });

  await step("SQL servers", async () => {
    for (const s of await az.list(`${sub}/providers/Microsoft.Sql/servers`, "2021-11-01")) {
      inventory.sqlServers++;
      await step(`firewall rules of ${s.name}`, async () => {
        for (const f of await az.list(`${s.id}/firewallRules`, "2021-11-01")) {
          const a = f.properties?.startIpAddress, b = f.properties?.endIpAddress;
          if (a === "0.0.0.0" && b === "255.255.255.255") add({ rule: "cloud.azure.sql-open-internet", severity: "critical", location: `${groupOf(s.id)}/${s.name}/${f.name}`, evidence: `${a} - ${b}`, title: `SQL server ${s.name} accepts connections from the whole internet`, detail: "A firewall rule allows every IPv4 address. The database is then protected by its password alone.", remediation: "Delete this rule and allow only your own addresses, or use a private endpoint." });
          else if (a === "0.0.0.0" && b === "0.0.0.0") add({ rule: "cloud.azure.sql-all-azure", severity: "low", location: `${groupOf(s.id)}/${s.name}`, title: `SQL server ${s.name} accepts connections from any Azure customer`, detail: "\"Allow Azure services\" lets any resource in Azure, including other customers', try to connect.", remediation: "Turn it off and use private endpoints or specific firewall rules instead." });
        }
      });
    }
  });

  await step("key vaults", async () => {
    for (const v of await az.list(`${sub}/providers/Microsoft.KeyVault/vaults`, "2022-07-01")) {
      inventory.keyVaults++;
      if (v.properties?.enablePurgeProtection !== true) add({ rule: "cloud.azure.keyvault-no-purge-protection", severity: "low", location: `${groupOf(v.id)}/${v.name}`, title: `Key vault ${v.name} can be purged at once`, detail: "Without purge protection, deleted keys and secrets can be destroyed for good before anyone notices.", remediation: "Turn on purge protection. It cannot be turned off again, which is the point." });
    }
  });

  await step("who owns the subscription", async () => {
    const owners = (await az.list(`${sub}/providers/Microsoft.Authorization/roleAssignments?$filter=atScope()`, "2022-04-01")).filter((r) => String(r.properties?.roleDefinitionId ?? "").toLowerCase().endsWith(OWNER_ROLE));
    if (owners.length > 3) add({ rule: "cloud.azure.too-many-owners", severity: "medium", location: target, evidence: `${owners.length} Owner assignments`, title: `${owners.length} identities own the whole subscription`, detail: "Every Owner can change anything, including who else has access. The more there are, the more accounts an attacker can aim at.", remediation: "Keep at most three Owners. Give everyone else Contributor or narrower roles, on resource groups rather than the subscription." });
  });

  await step("Microsoft Defender for Cloud", async () => {
    const plans = await az.list(`${sub}/providers/Microsoft.Security/pricings`, "2023-01-01");
    if (plans.length && plans.every((p) => p.properties?.pricingTier === "Free")) add({ rule: "cloud.azure.defender-off", severity: "low", location: target, title: "No Microsoft Defender for Cloud plan is on", detail: "Defender's threat detection for servers, storage and databases is off, so attacks inside the subscription go unnoticed by Azure.", remediation: "Turn on the Defender plans for the services you use (at least Servers, Storage and Databases)." });
  });

  await step("the activity log export", async () => {
    const settings = await az.list(`${sub}/providers/Microsoft.Insights/diagnosticSettings`, "2021-05-01-preview");
    if (!settings.length) add({ rule: "cloud.azure.activity-log-not-kept", severity: "medium", location: target, title: "The subscription's activity log is not kept", detail: "Azure keeps the activity log (who changed what) for 90 days only. Without exporting it, older changes cannot be investigated.", remediation: "Add a diagnostic setting on the subscription that sends the activity log to a Log Analytics workspace or a storage account." });
  });

  if (denied.length) add({ rule: "cloud.azure.not-permitted", severity: "info", location: target, title: `${denied.length} ${denied.length === 1 ? "check was" : "checks were"} not allowed`, evidence: denied.slice(0, 12).join("; "), detail: "The app registration Lucent Shield signs in as cannot read these, so they were not checked. They are not counted as passed.", remediation: "Give the app registration the Reader role on the subscription (and Security Reader for Defender)." });
  add({ rule: "scan.coverage", severity: "info", location: target, title: "What was checked", detail: `${inventory.networkSecurityGroups} network security groups, ${inventory.storageAccounts} storage accounts, ${inventory.sqlServers} SQL servers and ${inventory.keyVaults} key vaults, with ${az.calls} read-only requests.`, remediation: "Nothing to do." });
  return { tool: "Lucent Shield", version: "", target, mode: "cloud", startedAt, finishedAt: new Date().toISOString(), filesScanned: 0, findings, inventory };
}
