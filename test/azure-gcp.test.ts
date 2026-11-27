// Azure and Google Cloud: stand-ins answer like Microsoft sign-in, Azure
// Resource Manager, Google's token endpoint (which checks the RS256 signature
// with the key's public key) and Google's APIs. Accounts are connected,
// assessed and their secrets kept encrypted, through Lucent Shield.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createServer, type Server } from "node:http";
import { generateKeyPairSync, createVerify, createPublicKey } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

const SUB = "0b1f6471-1bf0-4dda-aec3-111122223333", SUB2 = "9c2a7d10-0000-4000-8000-444455556666";
const AZ = { tenantId: "72f988bf-86f1-41af-91ab-2d7cd011db47", clientId: "1b730954-1685-4b74-9bfd-dac224a7b894", clientSecret: "azure-secret-value-0123456789" };
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const GKEY = { type: "service_account", project_id: "kola-prod-01", client_email: "lucent-audit@kola-prod-01.iam.gserviceaccount.com", private_key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(), client_id: "1" };
const seen: string[] = [];
const OLD = "2024-01-01T00:00:00Z";
let azureSubs = [SUB];
const POOL = "projects/123456789012/locations/global/workloadIdentityPools/lucent-pool/providers/lucent-oidc";
const trusted = { subject: "" };
let lucentBase = "";
/** Like Microsoft and Google: fetch the issuer's published key and check the token. */
async function checkLucentToken(jwt: string, audience: string): Promise<string | null> {
  const [h, c, s] = String(jwt).split(".");
  const head = JSON.parse(Buffer.from(h, "base64url").toString()), claims = JSON.parse(Buffer.from(c, "base64url").toString());
  const conf = await (await fetch(`${claims.iss}/.well-known/openid-configuration`)).json();
  const keys = (await (await fetch(conf.jwks_uri)).json()).keys;
  const jwk = keys.find((k: any) => k.kid === head.kid);
  if (!jwk) return "unknown key";
  if (!createVerify("RSA-SHA256").update(`${h}.${c}`).verify(createPublicKey({ key: jwk, format: "jwk" }), Buffer.from(s, "base64url"))) return "bad signature";
  if (claims.iss !== lucentBase || conf.issuer !== lucentBase) return "untrusted issuer";
  if (claims.aud !== audience) return `wrong audience ${claims.aud}`;
  if (claims.sub !== trusted.subject) return "subject not trusted";
  if (claims.exp < Date.now() / 1000 || claims.exp - claims.iat > 3600) return "expired";
  return null;
}

async function azure(url: URL, method: string, body: string, auth: string): Promise<[number, unknown]> {
  if (url.pathname.endsWith("/oauth2/v2.0/token")) {
    const f = new URLSearchParams(body);
    if (f.get("client_assertion")) {
      if (f.get("client_assertion_type") !== "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || f.get("client_secret")) return [400, { error: "invalid_request" }];
      const bad = await checkLucentToken(f.get("client_assertion")!, "api://AzureADTokenExchange");
      if (bad || f.get("client_id") !== AZ.clientId) return [401, { error: "invalid_client", error_description: `AADSTS70021: No matching federated identity record found (${bad}).` }];
      return [200, { access_token: "az-token", token_type: "Bearer", expires_in: 3599 }];
    }
    if (f.get("client_secret") !== AZ.clientSecret || f.get("client_id") !== AZ.clientId || !url.pathname.includes(AZ.tenantId)) return [401, { error: "invalid_client", error_description: "AADSTS7000215: Invalid client secret provided." }];
    if (f.get("scope") !== "https://management.azure.com/.default") return [400, { error: "invalid_scope" }];
    return [200, { access_token: "az-token", token_type: "Bearer", expires_in: 3599 }];
  }
  if (auth !== "Bearer az-token") return [401, { error: { code: "InvalidAuthenticationToken", message: "no" } }];
  if (method !== "GET") return [405, {}];
  seen.push(`azure ${url.pathname}`);
  const p = url.pathname;
  if (p === "/subscriptions") return [200, { value: azureSubs.map((s) => ({ subscriptionId: s, displayName: s === SUB ? "Kola Production" : "Kola Test", tenantId: AZ.tenantId })) }];
  const sub = `/subscriptions/${SUB}`;
  if (p === `${sub}/providers/Microsoft.Network/networkSecurityGroups`) return [200, { value: [{ id: `${sub}/resourceGroups/web/providers/Microsoft.Network/networkSecurityGroups/web-nsg`, name: "web-nsg", properties: { securityRules: [
    { name: "rdp-anywhere", properties: { direction: "Inbound", access: "Allow", protocol: "Tcp", sourceAddressPrefix: "Internet", destinationPortRange: "3389" } },
    { name: "https", properties: { direction: "Inbound", access: "Allow", protocol: "Tcp", sourceAddressPrefix: "*", destinationPortRange: "443" } },
    { name: "ssh-office", properties: { direction: "Inbound", access: "Allow", protocol: "Tcp", sourceAddressPrefix: "41.58.0.0/16", destinationPortRange: "22" } } ] } }].filter(() => !url.searchParams.get("page")), nextLink: url.searchParams.get("page") ? undefined : `https://management.azure.com${sub}/providers/Microsoft.Network/networkSecurityGroups?api-version=2023-09-01&page=2` }];
  if (p === `${sub}/providers/Microsoft.Storage/storageAccounts`) return [200, { value: [{ id: `${sub}/resourceGroups/data/providers/Microsoft.Storage/storageAccounts/kolafiles`, name: "kolafiles", properties: { allowBlobPublicAccess: true, supportsHttpsTrafficOnly: true, minimumTlsVersion: "TLS1_0" } }] }];
  if (p === `${sub}/providers/Microsoft.Sql/servers`) return [200, { value: [{ id: `${sub}/resourceGroups/data/providers/Microsoft.Sql/servers/kola-sql`, name: "kola-sql" }] }];
  if (p === `${sub}/resourceGroups/data/providers/Microsoft.Sql/servers/kola-sql/firewallRules`) return [200, { value: [{ name: "AllowAll", properties: { startIpAddress: "0.0.0.0", endIpAddress: "255.255.255.255" } }] }];
  if (p === `${sub}/providers/Microsoft.KeyVault/vaults`) return [200, { value: [{ id: `${sub}/resourceGroups/sec/providers/Microsoft.KeyVault/vaults/kola-kv`, name: "kola-kv", properties: { enableSoftDelete: true } }] }];
  if (p === `${sub}/providers/Microsoft.Authorization/roleAssignments`) return [200, { value: [1, 2, 3, 4, 5].map((i) => ({ properties: { roleDefinitionId: `${sub}/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635`, principalId: `p${i}` } })) }];
  if (p === `${sub}/providers/Microsoft.Security/pricings`) return [403, { error: { code: "AuthorizationFailed", message: "The client does not have authorization to perform action 'Microsoft.Security/pricings/read'." } }];
  if (p === `${sub}/providers/Microsoft.Insights/diagnosticSettings`) return [200, { value: [] }];
  return [404, { error: { code: "NotFound", message: p } }];
}

async function google(host: string, path: string, method: string, body: string, auth: string): Promise<[number, unknown]> {
  if (host === "sts.googleapis.com" && path === "/v1/token") {
    const j = JSON.parse(body);
    if (j.audience !== `//iam.googleapis.com/${POOL}` || j.subjectTokenType !== "urn:ietf:params:oauth:token-type:jwt") return [400, { error: "invalid_request" }];
    const bad = await checkLucentToken(j.subjectToken, `https://iam.googleapis.com/${POOL}`);
    if (bad) return [400, { error: "invalid_grant", error_description: `The audience or subject is not allowed (${bad}).` }];
    return [200, { access_token: "federated-token", token_type: "Bearer", expires_in: 3600 }];
  }
  if (host === "iamcredentials.googleapis.com") {
    if (auth !== "Bearer federated-token" || !decodeURIComponent(path).includes("lucent-audit@kola-prod-01.iam.gserviceaccount.com:generateAccessToken")) return [403, { error: { code: 403, status: "PERMISSION_DENIED", message: "iam.serviceAccounts.getAccessToken denied" } }];
    if (!JSON.parse(body).scope.includes("https://www.googleapis.com/auth/cloud-platform.read-only")) return [400, { error: { code: 400, message: "scope" } }];
    return [200, { accessToken: "g-token", expireTime: new Date(Date.now() + 3600_000).toISOString() }];
  }
  if (host === "oauth2.googleapis.com" && path === "/token") {
    const f = new URLSearchParams(body);
    const [h, c, s] = String(f.get("assertion")).split(".");
    const ok = createVerify("RSA-SHA256").update(`${h}.${c}`).verify(publicKey, Buffer.from(s, "base64url"));
    const claims = JSON.parse(Buffer.from(c, "base64url").toString());
    if (!ok || f.get("grant_type") !== "urn:ietf:params:oauth:grant-type:jwt-bearer" || claims.iss !== GKEY.client_email) return [400, { error: "invalid_grant", error_description: "Invalid JWT Signature." }];
    if (claims.scope !== "https://www.googleapis.com/auth/cloud-platform.read-only") return [400, { error: "invalid_scope" }];
    return [200, { access_token: "g-token", expires_in: 3599, token_type: "Bearer" }];
  }
  if (auth !== "Bearer g-token") return [401, { error: { code: 401, status: "UNAUTHENTICATED", message: "no" } }];
  seen.push(`gcp ${method} ${host}${path}`);
  const P = "kola-prod-01";
  if (host === "cloudresourcemanager.googleapis.com" && path === `/v1/projects/${P}` && method === "GET") return [200, { projectId: P }];
  if (host === "cloudresourcemanager.googleapis.com" && path === `/v1/projects/${P}:getIamPolicy` && method === "POST") return [200, { bindings: [
    { role: "roles/editor", members: [`serviceAccount:123-compute@developer.gserviceaccount.com`] },
    { role: "roles/owner", members: ["user:founder@gmail.com", "user:ops@kola.ng"] },
    { role: "roles/viewer", members: ["allUsers"] } ] }];
  if (host === "compute.googleapis.com" && path === `/compute/v1/projects/${P}/global/firewalls`) return [200, { items: [
    { name: "default-allow-ssh", direction: "INGRESS", sourceRanges: ["0.0.0.0/0"], allowed: [{ IPProtocol: "tcp", ports: ["22"] }], network: "projects/x/global/networks/default" },
    { name: "web", direction: "INGRESS", sourceRanges: ["0.0.0.0/0"], allowed: [{ IPProtocol: "tcp", ports: ["80", "443"] }] },
    { name: "old-open", direction: "INGRESS", disabled: true, sourceRanges: ["0.0.0.0/0"], allowed: [{ IPProtocol: "all" }] } ] }];
  if (host === "storage.googleapis.com" && path === "/storage/v1/b") return [200, { items: [{ name: "kola-public-assets", iamConfiguration: { uniformBucketLevelAccess: { enabled: true } } }, { name: "kola-backups", iamConfiguration: { publicAccessPrevention: "enforced", uniformBucketLevelAccess: { enabled: true } } }] }];
  if (host === "storage.googleapis.com" && path === "/storage/v1/b/kola-public-assets/iam") return [200, { bindings: [{ role: "roles/storage.objectViewer", members: ["allUsers"] }] }];
  if (host === "storage.googleapis.com" && path === "/storage/v1/b/kola-backups/iam") return [200, { bindings: [] }];
  if (host === "iam.googleapis.com" && path === `/v1/projects/${P}/serviceAccounts`) return [200, { accounts: [{ email: "app@kola-prod-01.iam.gserviceaccount.com" }] }];
  if (host === "iam.googleapis.com" && path.endsWith("/keys")) return [200, { keys: [{ name: "projects/x/serviceAccounts/y/keys/abcdef0123456789", validAfterTime: OLD }] }];
  if (host === "sqladmin.googleapis.com") return [403, { error: { code: 403, status: "PERMISSION_DENIED", message: "cloudsql.instances.list denied" } }];
  return [404, { error: { code: 404, status: "NOT_FOUND", message: `${host}${path}` } }];
}

let fake: Server, proc: ChildProcess, base = "", dataDir = "";
before(async () => {
  fake = createServer((req, res) => {
    let body = ""; req.on("data", (c) => (body += c));
    req.on("end", async () => {
      const url = new URL(req.url ?? "/", "http://x");
      let out: [number, unknown];
      if (url.pathname.startsWith("/az-login/") || url.pathname.startsWith("/az/")) out = await azure(new URL(url.pathname.replace(/^\/(az-login|az)/, "") + url.search, "http://x"), req.method ?? "GET", body, String(req.headers.authorization ?? ""));
      else { const [, , host, ...rest] = url.pathname.split("/"); out = await google(host, "/" + rest.join("/"), req.method ?? "GET", body, String(req.headers.authorization ?? "")); }
      res.writeHead(out[0], { "content-type": "application/json" }); res.end(JSON.stringify(out[1]));
    });
  });
  await new Promise<void>((r) => fake.listen(0, "127.0.0.1", r));
  const f = `http://127.0.0.1:${(fake.address() as any).port}`;
  dataDir = mkdtempSync(join(tmpdir(), "ls-azgcp-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  lucentBase = base;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0", LUCENT_PUBLIC_URL: base, LUCENT_OIDC_INSECURE: "1", LUCENT_AZURE_LOGIN_ENDPOINT: `${f}/az-login`, LUCENT_AZURE_ENDPOINT: `${f}/az`, LUCENT_GCP_ENDPOINT: f };
  delete env.LUCENT_LIMITS;
  proc = spawn(process.execPath, [...process.execArgv, join(import.meta.dirname, "..", "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); fake?.close(); rmSync(dataDir, { recursive: true, force: true }); });
async function call(path: string, method = "GET", body?: unknown, cookie = "") {
  const r = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const raw = await r.text(); let data: any = null; try { data = JSON.parse(raw); } catch { /* text */ }
  return { status: r.status, data, raw, cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}
const rulesOf = (a: any) => a.findings.map((f: any) => `${f.rule}@${f.location ?? ""}`);

test("Azure: connect with a read-only app registration, assess, secret kept encrypted", async () => {
  const me = (await call("/api/signup", "POST", { name: "Ngozi", email: "ngozi@example.com", password: "Ngozi-Long-Password-1" })).cookie;
  const add = (b: object) => call("/api/v1/cloud/azure", "POST", { ...AZ, authorized: true, ...b }, me);
  assert.match((await add({ clientId: "nope" })).data.error, /client\) ID/);
  assert.match((await add({ clientSecret: "wrong-secret-value-000" })).data.error, /did not accept/);
  azureSubs = [SUB, SUB2];
  const choose = await add({});
  assert.equal(choose.status, 409, "more than one subscription: ask which");
  assert.equal(choose.data.subscriptions.length, 2);
  const c = await add({ subscriptionId: SUB, name: "Kola Production" });
  assert.equal(c.status, 200);
  const asset = c.data.asset;
  assert.equal(asset.target, `azure:${SUB}`);
  assert.equal((await add({ subscriptionId: SUB })).status, 409);
  assert.ok(!(await call(`/api/assets/${asset.id}`, "GET", undefined, me)).raw.includes(AZ.clientSecret));

  seen.length = 0;
  const scan = await call(`/api/assets/${asset.id}/scan`, "POST", { authorized: true }, me);
  assert.equal(scan.status, 200);
  const r = rulesOf(scan.data.asset);
  const has = (x: string, loc = "") => r.some((y: string) => y.startsWith(x + "@") && y.includes(loc));
  assert.ok(has("cloud.azure.nsg-open-admin-port", "rdp-anywhere"));
  assert.ok(!has("cloud.azure.nsg-open-admin-port", "ssh-office"), "an office range is not the internet");
  assert.ok(!has("cloud.azure.nsg-open-admin-port", "https"));
  assert.ok(has("cloud.azure.storage-public-access", "kolafiles"));
  assert.ok(has("cloud.azure.storage-old-tls", "kolafiles"));
  assert.ok(!has("cloud.azure.storage-http"));
  assert.ok(has("cloud.azure.sql-open-internet", "kola-sql"));
  assert.ok(has("cloud.azure.keyvault-no-purge-protection", "kola-kv"));
  assert.ok(has("cloud.azure.too-many-owners"));
  assert.ok(has("cloud.azure.activity-log-not-kept"));
  assert.match(scan.data.asset.findings.find((f: any) => f.rule === "cloud.azure.not-permitted").evidence, /Defender/);
  assert.ok(seen.every((x) => x.startsWith("azure ")), "only GET requests");
  assert.ok(seen.filter((x) => x.includes("networkSecurityGroups")).length === 2, "follows the next page");

  const db = new DatabaseSync(join(dataDir, "lucent.db"));
  const v = (db.prepare("SELECT value FROM asset_secrets WHERE asset_id = ?").get(asset.id) as { value: string }).value;
  assert.ok(v.startsWith("v1.") && !v.includes(AZ.clientSecret));
  db.close();
  assert.match((await call(`/api/v1/cloud/${asset.id}/credentials`, "POST", { ...AZ, clientSecret: "short" }, me)).data.error, /Value/);
  assert.equal((await call(`/api/v1/cloud/${asset.id}/credentials`, "POST", AZ, me)).status, 200);
});

test("Google Cloud: connect with a read-only service account key, assess, key kept encrypted", async () => {
  const me = (await call("/api/signup", "POST", { name: "Femi", email: "femi@example.com", password: "Femi-Long-Password-1" })).cookie;
  assert.match((await call("/api/v1/cloud/gcp", "POST", { key: "{not json", authorized: true }, me)).data.error, /whole JSON key/);
  const other = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  assert.match((await call("/api/v1/cloud/gcp", "POST", { key: JSON.stringify({ ...GKEY, private_key: other }), authorized: true }, me)).data.error, /did not accept this key/, "a wrong signature is refused");
  const c = await call("/api/v1/cloud/gcp", "POST", { key: JSON.stringify(GKEY), authorized: true }, me);
  assert.equal(c.status, 200);
  const asset = c.data.asset;
  assert.equal(asset.target, "gcp:kola-prod-01");
  assert.ok(!(await call(`/api/assets/${asset.id}`, "GET", undefined, me)).raw.includes("PRIVATE KEY"));

  seen.length = 0;
  const scan = await call(`/api/assets/${asset.id}/scan`, "POST", { authorized: true }, me);
  const r = rulesOf(scan.data.asset);
  const has = (x: string, loc = "") => r.some((y: string) => y.startsWith(x + "@") && y.includes(loc));
  assert.ok(has("cloud.gcp.project-public-role"));
  assert.ok(has("cloud.gcp.service-account-broad-role"));
  assert.ok(has("cloud.gcp.personal-owner"));
  assert.ok(has("cloud.gcp.no-data-access-logs"));
  assert.ok(has("cloud.gcp.firewall-open-admin-port", "default-allow-ssh"));
  assert.ok(!has("cloud.gcp.firewall-open-admin-port", "web") && !has("cloud.gcp.firewall-open-all"), "web ports and disabled rules are fine");
  assert.ok(has("cloud.gcp.bucket-public", "kola-public-assets"));
  assert.ok(!has("cloud.gcp.bucket-public", "kola-backups") && !has("cloud.gcp.bucket-no-public-prevention", "kola-backups"));
  assert.ok(has("cloud.gcp.old-key", "app@kola-prod-01"));
  assert.match(scan.data.asset.findings.find((f: any) => f.rule === "cloud.gcp.not-permitted").evidence, /Cloud SQL/);
  assert.ok(seen.every((x) => / GET /.test(x) || x.includes(":getIamPolicy")), "reads only (getIamPolicy is a read sent as POST)");

  const db = new DatabaseSync(join(dataDir, "lucent.db"));
  const v = (db.prepare("SELECT value FROM asset_secrets WHERE asset_id = ?").get(asset.id) as { value: string }).value;
  assert.ok(!v.includes("PRIVATE KEY") && !v.includes(GKEY.client_email));
  db.close();
  assert.match((await call(`/api/v1/cloud/${asset.id}/credentials`, "POST", { key: JSON.stringify({ ...GKEY, project_id: "another-project" }) }, me)).data.error, /not kola-prod-01/);
  const ov = (await call("/api/v1/overview", "GET", undefined, me)).data;
  assert.equal(ov.assets.groups.gcp.count, 1);
});

test("without secrets: Azure and Google Cloud trust Lucent Shield's signed token for one organisation", async () => {
  const me = (await call("/api/signup", "POST", { name: "Chidi", email: "chidi@example.com", password: "Chidi-Long-Password-1" })).cookie;
  const fed = (await call("/api/v1/cloud/federation", "GET", undefined, me)).data;
  assert.equal(fed.available, true);
  assert.equal(fed.issuer, base);
  assert.match(fed.subject, /^lucent:org:[0-9a-f-]{36}$/);
  const disc = await (await fetch(`${base}/.well-known/openid-configuration`)).json();
  assert.equal(disc.jwks_uri, `${base}/.well-known/jwks.json`);
  assert.equal((await (await fetch(disc.jwks_uri)).json()).keys[0].alg, "RS256");

  // The cloud trusts another organisation's subject: refused.
  trusted.subject = "lucent:org:someone-else";
  assert.match((await call("/api/v1/cloud/azure", "POST", { federated: true, tenantId: AZ.tenantId, clientId: AZ.clientId, subscriptionId: SUB, authorized: true }, me)).data.error, /did not accept/);
  trusted.subject = fed.subject;
  azureSubs = [SUB];
  const az = await call("/api/v1/cloud/azure", "POST", { federated: true, tenantId: AZ.tenantId, clientId: AZ.clientId, authorized: true, name: "Kola (no secret)" }, me);
  assert.equal(az.status, 200, JSON.stringify(az.data));
  assert.equal(az.data.asset.cloud.method, "federated");
  const s1 = await call(`/api/assets/${az.data.asset.id}/scan`, "POST", { authorized: true }, me);
  assert.ok(s1.data.asset.findings.some((f: any) => f.rule === "cloud.azure.sql-open-internet"));

  assert.match((await call("/api/v1/cloud/gcp", "POST", { federated: true, projectId: "kola-prod-01", provider: "nope", serviceAccount: "lucent-audit@kola-prod-01.iam.gserviceaccount.com", authorized: true }, me)).data.error, /provider's full name/);
  assert.match((await call("/api/v1/cloud/gcp", "POST", { federated: true, projectId: "kola-prod-01", provider: POOL, serviceAccount: "other-sa@kola-prod-01.iam.gserviceaccount.com", authorized: true }, me)).data.error, /did not accept/);
  const g = await call("/api/v1/cloud/gcp", "POST", { federated: true, projectId: "kola-prod-01", provider: `//iam.googleapis.com/${POOL}`, serviceAccount: "lucent-audit@kola-prod-01.iam.gserviceaccount.com", authorized: true }, me);
  assert.equal(g.status, 200, JSON.stringify(g.data));
  const s2 = await call(`/api/assets/${g.data.asset.id}/scan`, "POST", { authorized: true }, me);
  assert.ok(s2.data.asset.findings.some((f: any) => f.rule === "cloud.gcp.bucket-public"));

  const db = new DatabaseSync(join(dataDir, "lucent.db"));
  for (const id of [az.data.asset.id, g.data.asset.id]) assert.equal((db.prepare("SELECT COUNT(*) AS n FROM asset_secrets WHERE asset_id = ?").get(id) as { n: number }).n, 0, "nothing secret is stored");
  db.close();
});
