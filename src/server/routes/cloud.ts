// Cloud accounts: connecting an AWS account with a read-only key, replacing the key, choosing regions.
import { store, type Asset } from "../store.ts";
import { json, readBody, limiter } from "../http.ts";
import { whoAmI, AwsError, type AwsCredentials } from "../../scanners/aws.ts";
import { putSecret } from "../secrets.ts";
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

export async function cloudRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, org, user } = ctx;
  if (!path.startsWith("/api/v1/cloud")) return false;
  if (!need(ctx, "assets.write")) return true;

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

  const m = path.match(/^\/api\/v1\/cloud\/([0-9a-f-]{36})(\/credentials)?$/);
  if (!m) return false;
  const asset = store.get(m[1]);
  if (!asset || asset.orgId !== org.id || asset.kind !== "cloud" || !sees(ctx, asset.id) || !asset.cloud) { json(res, 404, { error: "Not found." }); return true; }

  if (m[2] && method === "POST") {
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
