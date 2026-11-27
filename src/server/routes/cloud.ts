// Cloud accounts: connecting an AWS account with a read-only key, replacing the key, choosing regions.
import { store, type Asset } from "../store.ts";
import { json, readBody, limiter } from "../http.ts";
import { whoAmI, AwsError, type AwsCredentials } from "../../scanners/aws.ts";
import { subscriptionsOf, AzureError, type AzureCredentials } from "../../scanners/azure.ts";
import { parseKey, Gcp, GcpError, PROVIDER, type GcpKey, type GcpAuth } from "../../scanners/gcp.ts";
import { issuer, subjectFor, sign } from "../oidc.ts";
import { putSecret, dropSecret } from "../secrets.ts";
import { ROLE_ARN, platformCredentials, platformAccount, externalIdFor, roleCredentials, setupFor } from "../awsrole.ts";
import * as D from "../departments.ts";
import { audit, need, sees, type Ctx } from "./ctx.ts";

const KEY_ID = /^(AKIA|ASIA)[A-Z0-9]{12,124}$/;
const REGION = /^[a-z]{2}(-gov)?-[a-z]+-\d$/;
const tries = limiter(10, 10 * 60_000);
const hint = (id: string) => `${id.slice(0, 4)}…${id.slice(-4)}`;

function credentials(body: any): AwsCredentials | string {
  const accessKeyId = String(body.accessKeyId ?? "").trim();
  const secretAccessKey = String(body.secretAccessKey ?? "").trim();
  const sessionToken = String(body.sessionToken ?? "").trim() || undefined;
  if (!KEY_ID.test(accessKeyId)) return "That does not look like an AWS access key ID (it starts with AKIA).";
  if (secretAccessKey.length < 30 || secretAccessKey.length > 128) return "Paste the secret access key that came with the key ID.";
  return { accessKeyId, secretAccessKey, sessionToken };
}
function regionsOf(v: unknown): string[] | string {
  if (v === undefined || v === null || v === "") return [];
  const list = (Array.isArray(v) ? v : String(v).split(/[\s,]+/)).map((x) => String(x).trim()).filter(Boolean);
  if (list.length > 40 || list.some((r) => !REGION.test(r))) return "Regions are names like eu-west-2 or us-east-1, separated by commas.";
  return [...new Set(list)];
}
/** Asks AWS who the key belongs to. A root key is refused: it can do anything. */
async function identify(cred: AwsCredentials): Promise<{ accountId: string; arn: string } | string> {
  try {
    const me = await whoAmI(cred);
    if (!/^\d{12}$/.test(me.accountId)) return "AWS did not say which account this key belongs to.";
    if (/:root$/.test(me.arn)) return "This is the root user's key. Lucent Shield does not accept it, because it can do anything in the account. Create an IAM user with only the SecurityAudit policy and use its key.";
    return me;
  } catch (e) {
    if (e instanceof AwsError && /InvalidClientTokenId|SignatureDoesNotMatch/.test(e.code)) return "AWS does not recognise this key. Check both parts were copied in full.";
    if (e instanceof AwsError && e.code === "ExpiredToken") return "This temporary key has expired.";
    return `Could not reach AWS: ${e instanceof Error ? e.message : String(e)}`;
  }
}

/** Steps into the role once, to prove it works, and says whose account it is. */
async function tryRole(orgId: string, roleArn: string): Promise<{ accountId: string; arn: string } | string> {
  if (!platformCredentials()) return "This installation has no AWS identity of its own, so it cannot use roles. Use a read-only key instead.";
  try {
    const temp = await roleCredentials(store.org(orgId)!, roleArn);
    const me = await whoAmI(temp);
    return { accountId: me.accountId, arn: me.arn };
  } catch (e) {
    if (e instanceof AwsError && /AccessDenied/.test(e.code)) return "AWS would not let Lucent Shield use this role. Check that it trusts Lucent Shield's account and requires exactly the external ID shown here.";
    return `Could not use the role: ${e instanceof Error ? e.message : String(e)}`;
  }
}

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TENANT = /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+)$/i;
function azureCreds(body: any): AzureCredentials | string {
  const tenantId = String(body.tenantId ?? "").trim(), clientId = String(body.clientId ?? "").trim(), clientSecret = String(body.clientSecret ?? "").trim();
  if (!TENANT.test(tenantId)) return "The directory (tenant) ID is a code like 72f988bf-86f1-41af-91ab-2d7cd011db47.";
  if (!GUID.test(clientId)) return "The application (client) ID is a code like 1b730954-1685-4b74-9bfd-dac224a7b894.";
  if (clientSecret.length < 10 || clientSecret.length > 200) return "Paste the client secret's Value (not its ID).";
  return { tenantId, clientId, clientSecret };
}
async function azureSubscriptions(cred: AzureCredentials): Promise<{ id: string; name: string }[] | string> {
  try { return await subscriptionsOf(cred); }
  catch (e) {
    if (e instanceof AzureError && /invalid_client|unauthorized_client|invalid_request|AADSTS/i.test(`${e.code} ${e.message}`)) return "Microsoft did not accept these details. Check the tenant ID, the client ID and the secret's Value, and that the secret has not expired.";
    return `Could not reach Azure: ${e instanceof Error ? e.message : String(e)}`;
  }
}
async function gcpCheck(key: GcpAuth): Promise<string | null> {
  try { const g = new Gcp(key); await g.signIn(); await g.call("GET", `https://cloudresourcemanager.googleapis.com/v1/projects/${encodeURIComponent(key.project_id)}`); return null; }
  catch (e) {
    if ("federated" in key && e instanceof GcpError && e.status && e.status < 500) return `Google did not accept Lucent Shield's token: ${e.message} Check the pool's provider trusts ${issuer()} and that subject ${"federated" in key ? "lucent:org:…" : ""} may use the service account (Workload Identity User).`;
    if (e instanceof GcpError && /invalid_grant|invalid_client|BadKey/.test(e.code)) return "Google did not accept this key. It may have been deleted or disabled.";
    if (e instanceof GcpError && e.status === 403) return `The service account cannot see project ${key.project_id}. Give it the Viewer and Security Reviewer roles there.`;
    return `Could not reach Google Cloud: ${e instanceof Error ? e.message : String(e)}`;
  }
}
export const AZURE_AUDIENCE = "api://AzureADTokenExchange";
/** Credentials without a secret: a fresh token signed by Lucent Shield each time. */
export const azureFederated = (orgId: string, tenantId: string, clientId: string): AzureCredentials => ({ tenantId, clientId, assertion: () => sign(orgId, AZURE_AUDIENCE) });
export const gcpFederated = (orgId: string, projectId: string, provider: string, serviceAccount: string): GcpAuth => ({ federated: true, project_id: projectId, provider, serviceAccount, assertion: (aud) => sign(orgId, aud) });

/** Adds a cloud account: the same rules for every provider. */
function addCloud(ctx: Ctx, input: { provider: "azure" | "gcp"; target: string; id: string; name: string; hint: string; departmentId: string | null; secret: object | null; reference: string; fed?: NonNullable<Asset["cloud"]>["fed"] }) {
  const { org, user } = ctx;
  const asset = store.add({ orgId: org.id, ownerId: user.id, name: input.name, kind: "cloud", target: input.target, authorized: true });
  store.updateAsset(asset.id, (a) => { a.verified = true; a.verifiedBy = `${input.provider}-${input.secret ? "key" : "federated"}`; a.departmentId = input.departmentId; a.cloud = { provider: input.provider, method: input.secret ? "key" : "federated", fed: input.fed, accountId: input.id, arn: input.hint, keyHint: input.hint, regions: [], connectedAt: new Date().toISOString() }; });
  if (input.secret) putSecret(asset.id, org.id, input.provider, input.secret);
  store.logAuthorization({ orgId: org.id, assetId: asset.id, name: input.name, kind: "cloud", target: input.target, ip: ctx.ip, userId: user.id, email: user.email, reference: input.reference });
  store.addEvent({ orgId: org.id, assetId: asset.id, assetName: input.name, type: "added", text: `Connected ${input.provider === "azure" ? "Azure subscription" : "Google Cloud project"} ${input.id}` });
  audit(ctx, "cloud.connected", input.target, { asset: asset.id, provider: input.provider, identity: input.hint });
  return store.get(asset.id)!;
}
function departmentOf(ctx: Ctx, body: any): string | null | { error: string } {
  const departmentId = body.departmentId ? String(body.departmentId) : null;
  if (departmentId && !D.get(ctx.org.id, departmentId)) return { error: "That department was not found." };
  if (ctx.scope && !(departmentId && ctx.scope.departments.has(departmentId))) return { error: "Choose one of your departments for this account." };
  return departmentId;
}

export async function cloudRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, org, user } = ctx;
  if (!path.startsWith("/api/v1/cloud")) return false;
  if (!need(ctx, "assets.write")) return true;

  // What a customer needs to create the role: Lucent Shield's account, their organisation's external ID.
  if (path === "/api/v1/cloud/aws/setup" && method === "GET") {
    const acct = platformCredentials() ? await platformAccount() : null;
    if (!acct) { json(res, 200, { available: false, reason: platformCredentials() ? "This installation's own AWS identity is not working right now." : "This installation has no AWS identity of its own yet, so only read-only keys can be used." }); return true; }
    const externalId = externalIdFor(store.org(org.id)!);
    json(res, 200, { available: true, lucentAccount: acct, externalId, roleName: "LucentShieldAudit", ...setupFor(acct, externalId) });
    return true;
  }

  // What a customer needs to trust Lucent Shield without giving it a secret.
  if (path === "/api/v1/cloud/federation" && method === "GET") {
    const iss = issuer();
    json(res, 200, iss ? { available: true, issuer: iss, subject: subjectFor(org.id), azureAudience: AZURE_AUDIENCE } : { available: false, reason: "This installation needs a public HTTPS address (LUCENT_PUBLIC_URL) for Microsoft and Google to check its tokens. Until then, use a secret or key." });
    return true;
  }

  if (path === "/api/v1/cloud/azure" && method === "POST") {
    if (!tries(org.id)) { json(res, 429, { error: "Too many attempts. Try again in a few minutes." }); return true; }
    const body = await readBody(req);
    if (body.authorized !== true) { json(res, 400, { error: "Confirm the subscription is yours, or that you are allowed to review it." }); return true; }
    const fed = body.federated === true;
    if (fed && !issuer()) { json(res, 400, { error: "This installation cannot connect without a secret yet: it needs a public HTTPS address." }); return true; }
    const cred = fed ? (GUID.test(String(body.clientId ?? "").trim()) && TENANT.test(String(body.tenantId ?? "").trim()) ? azureFederated(org.id, String(body.tenantId).trim(), String(body.clientId).trim()) : "Enter the directory (tenant) ID and the application (client) ID.") : azureCreds(body);
    if (typeof cred === "string") { json(res, 400, { error: cred }); return true; }
    const dep = departmentOf(ctx, body);
    if (dep && typeof dep === "object") { json(res, 400, dep); return true; }
    const subs = await azureSubscriptions(cred);
    if (typeof subs === "string") { json(res, 400, { error: subs }); return true; }
    if (!subs.length) { json(res, 400, { error: "This app registration cannot see any subscription. Give it the Reader role on the subscription (Access control (IAM), Add role assignment)." }); return true; }
    const wanted = String(body.subscriptionId ?? "").trim();
    const sub = wanted ? subs.find((s) => s.id === wanted) : subs.length === 1 ? subs[0] : null;
    if (!sub) { json(res, wanted ? 400 : 409, { error: wanted ? "This app registration cannot see that subscription." : "It can see more than one subscription. Choose which one to connect.", subscriptions: subs }); return true; }
    const target = `azure:${sub.id}`;
    if (store.list(org.id).some((a) => a.kind === "cloud" && a.target === target)) { json(res, 409, { error: `Subscription ${sub.name} is already connected.` }); return true; }
    const a = addCloud(ctx, { provider: "azure", target, id: sub.id, name: String(body.name ?? "").trim().slice(0, 100) || `Azure ${sub.name}`, hint: `app ${cred.clientId.slice(0, 8)}…`, departmentId: dep as string | null, secret: fed ? null : cred, fed: fed ? { tenantId: cred.tenantId, clientId: cred.clientId } : undefined, reference: fed ? "Read-only app registration trusting Lucent Shield (no secret), set up by the subscription's owner" : "Read-only app registration given by the subscription's owner" });
    json(res, 200, { asset: { ...a, findings: undefined } });
    return true;
  }

  if (path === "/api/v1/cloud/gcp" && method === "POST") {
    if (!tries(org.id)) { json(res, 429, { error: "Too many attempts. Try again in a few minutes." }); return true; }
    const body = await readBody(req);
    if (body.authorized !== true) { json(res, 400, { error: "Confirm the project is yours, or that you are allowed to review it." }); return true; }
    const fed = body.federated === true;
    if (fed && !issuer()) { json(res, 400, { error: "This installation cannot connect without a key yet: it needs a public HTTPS address." }); return true; }
    let key: GcpAuth | string;
    if (fed) {
      const projectId = String(body.projectId ?? "").trim(), provider = String(body.provider ?? "").trim().replace(/^\/\/iam\.googleapis\.com\//, ""), sa = String(body.serviceAccount ?? "").trim();
      key = !/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(projectId) ? "Enter the project ID, like kola-prod-01."
        : !PROVIDER.test(provider) ? "Enter the provider's full name: projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER."
        : !/^[\w-]{6,30}@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$/.test(sa) ? "Enter the service account's email, like lucent-shield-audit@kola-prod-01.iam.gserviceaccount.com."
        : gcpFederated(org.id, projectId, provider, sa);
    } else key = parseKey(body.key);
    if (typeof key === "string") { json(res, 400, { error: key }); return true; }
    const dep = departmentOf(ctx, body);
    if (dep && typeof dep === "object") { json(res, 400, dep); return true; }
    const bad = await gcpCheck(key);
    if (bad) { json(res, 400, { error: bad }); return true; }
    const target = `gcp:${key.project_id}`;
    if (store.list(org.id).some((a) => a.kind === "cloud" && a.target === target)) { json(res, 409, { error: `Project ${key.project_id} is already connected.` }); return true; }
    const hint = "federated" in key ? key.serviceAccount : key.client_email;
    const a = addCloud(ctx, { provider: "gcp", target, id: key.project_id, name: String(body.name ?? "").trim().slice(0, 100) || `Google Cloud ${key.project_id}`, hint, departmentId: dep as string | null, secret: "federated" in key ? null : key, fed: "federated" in key ? { provider: key.provider, serviceAccount: key.serviceAccount } : undefined, reference: "federated" in key ? "Read-only service account trusting Lucent Shield through workload identity (no key), set up by the project's owner" : "Read-only service account given by the project's owner" });
    json(res, 200, { asset: { ...a, findings: undefined } });
    return true;
  }

  if (path === "/api/v1/cloud/aws/role" && method === "POST") {
    if (!tries(org.id)) { json(res, 429, { error: "Too many attempts. Try again in a few minutes." }); return true; }
    const body = await readBody(req);
    if (body.authorized !== true) { json(res, 400, { error: "Confirm the account is yours, or that you are allowed to review it." }); return true; }
    const roleArn = String(body.roleArn ?? "").trim();
    const mm = ROLE_ARN.exec(roleArn);
    if (!mm) { json(res, 400, { error: "Paste the role's ARN. It looks like arn:aws:iam::123456789012:role/LucentShieldAudit." }); return true; }
    const regions = regionsOf(body.regions);
    if (typeof regions === "string") { json(res, 400, { error: regions }); return true; }
    const departmentId = body.departmentId ? String(body.departmentId) : null;
    if (departmentId && !D.get(org.id, departmentId)) { json(res, 400, { error: "That department was not found." }); return true; }
    if (ctx.scope && !(departmentId && ctx.scope.departments.has(departmentId))) { json(res, 400, { error: "Choose one of your departments for this account." }); return true; }
    const me = await tryRole(org.id, roleArn);
    if (typeof me === "string") { json(res, 400, { error: me }); return true; }
    if (me.accountId !== mm[1]) { json(res, 400, { error: "The role answered for a different account than its ARN names." }); return true; }
    const target = `aws:${me.accountId}`;
    if (store.list(org.id).some((a) => a.kind === "cloud" && a.target === target)) { json(res, 409, { error: `AWS account ${me.accountId} is already connected. Switch it to the role from its card instead.` }); return true; }
    const name = String(body.name ?? "").trim().slice(0, 100) || `AWS ${me.accountId}`;
    const asset = store.add({ orgId: org.id, ownerId: user.id, name, kind: "cloud", target, authorized: true });
    store.updateAsset(asset.id, (a) => { a.verified = true; a.verifiedBy = "aws-role"; a.departmentId = departmentId; a.cloud = { provider: "aws", method: "role", roleArn, accountId: me.accountId, arn: me.arn, keyHint: "role", regions, connectedAt: new Date().toISOString() }; });
    store.logAuthorization({ orgId: org.id, assetId: asset.id, name, kind: "cloud", target, ip: ctx.ip, userId: user.id, email: user.email, reference: `Read-only role ${roleArn} created by the account's owner` });
    store.addEvent({ orgId: org.id, assetId: asset.id, assetName: name, type: "added", text: `Connected AWS account ${me.accountId} through a role` });
    audit(ctx, "cloud.connected", target, { asset: asset.id, provider: "aws", method: "role", role: roleArn, regions });
    json(res, 200, { asset: { ...store.get(asset.id)!, findings: undefined } });
    return true;
  }

  if (path === "/api/v1/cloud/aws" && method === "POST") {
    if (!tries(org.id)) { json(res, 429, { error: "Too many attempts. Try again in a few minutes." }); return true; }
    const body = await readBody(req);
    if (body.authorized !== true) { json(res, 400, { error: "Confirm the account is yours, or that you are allowed to review it." }); return true; }
    const cred = credentials(body);
    if (typeof cred === "string") { json(res, 400, { error: cred }); return true; }
    const regions = regionsOf(body.regions);
    if (typeof regions === "string") { json(res, 400, { error: regions }); return true; }
    const departmentId = body.departmentId ? String(body.departmentId) : null;
    if (departmentId && !D.get(org.id, departmentId)) { json(res, 400, { error: "That department was not found." }); return true; }
    if (ctx.scope && !(departmentId && ctx.scope.departments.has(departmentId))) { json(res, 400, { error: "Choose one of your departments for this account." }); return true; }
    const me = await identify(cred);
    if (typeof me === "string") { json(res, 400, { error: me }); return true; }
    const target = `aws:${me.accountId}`;
    if (store.list(org.id).some((a) => a.kind === "cloud" && a.target === target)) { json(res, 409, { error: `AWS account ${me.accountId} is already connected. Replace its key from its card instead.` }); return true; }
    const name = String(body.name ?? "").trim().slice(0, 100) || `AWS ${me.accountId}`;
    const asset = store.add({ orgId: org.id, ownerId: user.id, name, kind: "cloud", target, authorized: true });
    const cloud: NonNullable<Asset["cloud"]> = { provider: "aws", accountId: me.accountId, arn: me.arn, keyHint: hint(cred.accessKeyId), regions, connectedAt: new Date().toISOString() };
    store.updateAsset(asset.id, (a) => { a.verified = true; a.verifiedBy = "aws-key"; a.cloud = cloud; a.departmentId = departmentId; });
    putSecret(asset.id, org.id, "aws", cred);
    store.logAuthorization({ orgId: org.id, assetId: asset.id, name, kind: "cloud", target, ip: ctx.ip, userId: user.id, email: user.email, reference: "Read-only access key given by the account's owner" });
    store.addEvent({ orgId: org.id, assetId: asset.id, assetName: name, type: "added", text: `Connected AWS account ${me.accountId}` });
    audit(ctx, "cloud.connected", target, { asset: asset.id, provider: "aws", identity: me.arn, key: hint(cred.accessKeyId), regions });
    json(res, 200, { asset: { ...store.get(asset.id)!, findings: undefined } });
    return true;
  }

  const m = path.match(/^\/api\/v1\/cloud\/([0-9a-f-]{36})(\/credentials|\/role)?$/);
  if (!m) return false;
  const asset = store.get(m[1]);
  if (!asset || asset.orgId !== org.id || asset.kind !== "cloud" || !sees(ctx, asset.id) || !asset.cloud) { json(res, 404, { error: "Not found." }); return true; }

  // Moving an account from a stored key to a role: the key is deleted once the role works.
  if (m[2] === "/role" && method === "POST") {
    if (!tries(org.id)) { json(res, 429, { error: "Too many attempts. Try again in a few minutes." }); return true; }
    const roleArn = String((await readBody(req)).roleArn ?? "").trim();
    const mm = ROLE_ARN.exec(roleArn);
    if (!mm) { json(res, 400, { error: "Paste the role's ARN. It looks like arn:aws:iam::123456789012:role/LucentShieldAudit." }); return true; }
    if (mm[1] !== asset.cloud.accountId) { json(res, 400, { error: `This role is in account ${mm[1]}, not ${asset.cloud.accountId}.` }); return true; }
    const me = await tryRole(org.id, roleArn);
    if (typeof me === "string") { json(res, 400, { error: me }); return true; }
    store.updateAsset(asset.id, (a) => { a.cloud!.method = "role"; a.cloud!.roleArn = roleArn; a.cloud!.arn = me.arn; a.cloud!.keyHint = "role"; a.verifiedBy = "aws-role"; });
    dropSecret(asset.id);
    audit(ctx, "cloud.moved-to-role", asset.target, { asset: asset.id, role: roleArn, keyDeleted: true });
    json(res, 200, { ok: true, note: "The stored key was deleted. Deactivate it in AWS too." });
    return true;
  }

  if (m[2] === "/credentials" && method === "POST" && asset.cloud.provider !== "aws") {
    if (!tries(org.id)) { json(res, 429, { error: "Too many attempts. Try again in a few minutes." }); return true; }
    const body = await readBody(req);
    if (asset.cloud.provider === "azure") {
      const cred = azureCreds(body);
      if (typeof cred === "string") { json(res, 400, { error: cred }); return true; }
      const subs = await azureSubscriptions(cred);
      if (typeof subs === "string") { json(res, 400, { error: subs }); return true; }
      if (!subs.some((s) => s.id === asset.cloud!.accountId)) { json(res, 400, { error: "These details cannot see this subscription." }); return true; }
      putSecret(asset.id, org.id, "azure", cred);
      store.updateAsset(asset.id, (a) => { a.cloud!.keyHint = `app ${cred.clientId.slice(0, 8)}…`; });
    } else {
      const key = parseKey(body.key);
      if (typeof key === "string") { json(res, 400, { error: key }); return true; }
      if (key.project_id !== asset.cloud.accountId) { json(res, 400, { error: `This key is for project ${key.project_id}, not ${asset.cloud.accountId}.` }); return true; }
      const bad = await gcpCheck(key);
      if (bad) { json(res, 400, { error: bad }); return true; }
      putSecret(asset.id, org.id, "gcp", key);
      store.updateAsset(asset.id, (a) => { a.cloud!.keyHint = key.client_email; });
    }
    audit(ctx, "cloud.key-replaced", asset.target, { asset: asset.id, provider: asset.cloud.provider });
    json(res, 200, { ok: true });
    return true;
  }

  if (m[2] === "/credentials" && method === "POST") {
    if (!tries(org.id)) { json(res, 429, { error: "Too many attempts. Try again in a few minutes." }); return true; }
    const cred = credentials(await readBody(req));
    if (typeof cred === "string") { json(res, 400, { error: cred }); return true; }
    const me = await identify(cred);
    if (typeof me === "string") { json(res, 400, { error: me }); return true; }
    if (me.accountId !== asset.cloud.accountId) { json(res, 400, { error: `This key belongs to account ${me.accountId}, not ${asset.cloud.accountId}.` }); return true; }
    putSecret(asset.id, org.id, "aws", cred);
    store.updateAsset(asset.id, (a) => { a.cloud!.keyHint = hint(cred.accessKeyId); a.cloud!.arn = me.arn; });
    audit(ctx, "cloud.key-replaced", asset.target, { asset: asset.id, identity: me.arn, key: hint(cred.accessKeyId) });
    json(res, 200, { ok: true });
    return true;
  }
  if (!m[2] && method === "PATCH") {
    const regions = regionsOf((await readBody(req)).regions);
    if (typeof regions === "string") { json(res, 400, { error: regions }); return true; }
    store.updateAsset(asset.id, (a) => { a.cloud!.regions = regions; });
    audit(ctx, "cloud.regions-changed", asset.target, { asset: asset.id, regions });
    json(res, 200, { ok: true, regions });
    return true;
  }
  return false;
}
