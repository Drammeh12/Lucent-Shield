// AWS: the request signing matches AWS's published test suite; a stand-in AWS
// answers like the real APIs, and an account is connected, assessed and
// disconnected through Lucent Shield, with the key never shown or stored in clear.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createServer, type Server } from "node:http";
import { mkdtempSync, rmSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { signV4, parseXml, all, text } from "../src/scanners/aws.ts";

test("SigV4 matches AWS's test suite (get-vanilla, post-x-www-form-urlencoded)", () => {
  const cred = { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" };
  const now = new Date("2015-08-30T12:36:00Z");
  const get = signV4({ method: "GET", url: "https://example.amazonaws.com/", headers: {} }, cred, "us-east-1", "service", now);
  assert.equal(get.authorization, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31");
  const post = signV4({ method: "POST", url: "https://example.amazonaws.com/", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: "Param1=value1" }, cred, "us-east-1", "service", now);
  assert.match(post.authorization, /SignedHeaders=content-type;host;x-amz-date, Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a$/);
  const x = parseXml(`<?xml version="1.0"?><R xmlns="https://x"><L><member><N>a&amp;b</N></member><member><N><![CDATA[<c>]]></N></member></L><E/></R>`);
  assert.deepEqual(all(x, "N").map((n) => n.text), ["a&b", "<c>"]);
  assert.equal(text(x, "E"), "");
});

/* ---------------- a stand-in AWS ---------------- */

const ACCOUNT = "111122223333";
const GOOD = { accessKeyId: "AKIAGOODGOODGOOD1234", secretAccessKey: "goodSecretKey0123456789abcdefghijklmnopqr" };
const ROOT = { accessKeyId: "AKIAROOTROOTROOT1234", secretAccessKey: "rootSecretKey0123456789abcdefghijklmnopqr" };
const OTHER = { accessKeyId: "AKIAOTHEROTHEROTH123", secretAccessKey: "otherSecretKey123456789abcdefghijklmnopq" };
const PLATFORM = { accessKeyId: "AKIALUCENTPLATFORM12", secretAccessKey: "platformSecret0123456789abcdefghijklmnop" };
const TEMP = { accessKeyId: "ASIATEMPTEMPTEMP1234", token: "temp-session-token" };
const state = { externalId: "" };
const calls: string[] = [];
const err = (code: string, status = 400) => ({ status, body: `<ErrorResponse><Error><Type>Sender</Type><Code>${code}</Code><Message>${code} here</Message></Error></ErrorResponse>` });
const ok = (inner: string) => ({ status: 200, body: `<?xml version="1.0" encoding="UTF-8"?><Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/">${inner}</Response>` });

function answer(service: string, region: string, rest: string, form: URLSearchParams, keyId: string, target: string, token = ""): { status: number; body: string } {
  const action = form.get("Action") ?? target.replace(/^.*\./, "") ?? rest;
  calls.push(`${service}:${region}:${action || rest}`);
  if (service === "sts" && form.get("Action") === "AssumeRole") {
    // Like AWS: only Lucent Shield's own identity, only the trusted role name, only with the organisation's external ID.
    if (keyId !== PLATFORM.accessKeyId) return err("AccessDenied", 403);
    if (form.get("RoleArn") !== `arn:aws:iam::${ACCOUNT}:role/LucentShieldAudit` || !state.externalId || form.get("ExternalId") !== state.externalId) return err("AccessDenied", 403);
    return ok(`<AssumeRoleResult><Credentials><AccessKeyId>${TEMP.accessKeyId}</AccessKeyId><SecretAccessKey>tempSecret0123456789abcdefghijklmnopqrst</SecretAccessKey><SessionToken>${TEMP.token}</SessionToken><Expiration>${new Date(Date.now() + 3600_000).toISOString()}</Expiration></Credentials></AssumeRoleResult>`);
  }
  if (service === "sts" && keyId === PLATFORM.accessKeyId) return ok(`<GetCallerIdentityResult><Arn>arn:aws:iam::444455556666:user/lucent-shield</Arn><UserId>AIDALUCENT</UserId><Account>444455556666</Account></GetCallerIdentityResult>`);
  if (service === "sts" && keyId === TEMP.accessKeyId) {
    if (token !== TEMP.token) return err("InvalidClientTokenId", 403);
    return ok(`<GetCallerIdentityResult><Arn>arn:aws:sts::${ACCOUNT}:assumed-role/LucentShieldAudit/lucent-shield</Arn><UserId>AROAEXAMPLE:lucent-shield</UserId><Account>${ACCOUNT}</Account></GetCallerIdentityResult>`);
  }
  if (service === "sts") {
    if (keyId === ROOT.accessKeyId) return ok(`<GetCallerIdentityResult><Arn>arn:aws:iam::${ACCOUNT}:root</Arn><UserId>${ACCOUNT}</UserId><Account>${ACCOUNT}</Account></GetCallerIdentityResult>`);
    if (keyId === OTHER.accessKeyId) return ok(`<GetCallerIdentityResult><Arn>arn:aws:iam::999988887777:user/x</Arn><UserId>AIDX</UserId><Account>999988887777</Account></GetCallerIdentityResult>`);
    if (keyId !== GOOD.accessKeyId) return err("InvalidClientTokenId", 403);
    return ok(`<GetCallerIdentityResult><Arn>arn:aws:iam::${ACCOUNT}:user/lucent-audit</Arn><UserId>AIDAEXAMPLE</UserId><Account>${ACCOUNT}</Account></GetCallerIdentityResult>`);
  }
  if (service === "iam") {
    if (action === "GetAccountSummary") return ok(`<GetAccountSummaryResult><SummaryMap><entry><key>AccountMFAEnabled</key><value>0</value></entry><entry><key>AccountAccessKeysPresent</key><value>0</value></entry><entry><key>Users</key><value>2</value></entry></SummaryMap></GetAccountSummaryResult>`);
    if (action === "GetAccountPasswordPolicy") return err("NoSuchEntity", 404);
    if (action === "ListUsers") return ok(`<ListUsersResult><IsTruncated>false</IsTruncated><Users><member><UserName>ada</UserName><Arn>arn:aws:iam::${ACCOUNT}:user/ada</Arn></member><member><UserName>deploy-bot</UserName><Arn>arn:aws:iam::${ACCOUNT}:user/deploy-bot</Arn></member></Users></ListUsersResult>`);
    if (action === "GetLoginProfile") return form.get("UserName") === "ada" ? ok(`<GetLoginProfileResult><LoginProfile><UserName>ada</UserName></LoginProfile></GetLoginProfileResult>`) : err("NoSuchEntity", 404);
    if (action === "ListMFADevices") return ok(`<ListMFADevicesResult><MFADevices/></ListMFADevicesResult>`);
    if (action === "ListAccessKeys") return ok(`<ListAccessKeysResult><AccessKeyMetadata>${form.get("UserName") === "ada" ? `<member><AccessKeyId>AKIAADAOLDKEY0000000</AccessKeyId><Status>Active</Status><CreateDate>2024-01-02T00:00:00Z</CreateDate></member>` : `<member><AccessKeyId>AKIABOTNEWKEY000000</AccessKeyId><Status>Active</Status><CreateDate>${new Date().toISOString()}</CreateDate></member>`}</AccessKeyMetadata></ListAccessKeysResult>`);
  }
  if (service === "ec2") {
    if (action === "DescribeRegions") return ok(`<regionInfo><item><regionName>us-east-1</regionName></item><item><regionName>eu-west-2</regionName></item></regionInfo>`);
    if (action === "DescribeSecurityGroups") return ok(region === "eu-west-2"
      ? `<securityGroupInfo><item><groupId>sg-0abc</groupId><groupName>web</groupName><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item><item><ipProtocol>tcp</ipProtocol><fromPort>443</fromPort><toPort>443</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissions></item></securityGroupInfo>`
      : `<securityGroupInfo><item><groupId>sg-0def</groupId><groupName>internal</groupName><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>5432</fromPort><toPort>5432</toPort><ipRanges><item><cidrIp>10.0.0.0/16</cidrIp></item></ipRanges></item></ipPermissions></item></securityGroupInfo>`);
    if (action === "GetEbsEncryptionByDefault") return region === "eu-west-2" ? err("UnauthorizedOperation", 403) : ok(`<ebsEncryptionByDefault>false</ebsEncryptionByDefault>`);
  }
  if (service === "s3control") return { status: 404, body: `<Error><Code>NoSuchPublicAccessBlockConfiguration</Code><Message>none</Message></Error>` };
  if (service === "s3") {
    const [bucket, q] = [rest.split("?")[0].replace(/^\//, ""), rest.split("?")[1] ?? ""];
    if (!bucket) return { status: 200, body: `<ListAllMyBucketsResult><Buckets><Bucket><Name>public-photos</Name></Bucket><Bucket><Name>private-data</Name></Bucket></Buckets></ListAllMyBucketsResult>` };
    if (q.startsWith("location")) return { status: 200, body: `<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">${bucket === "public-photos" ? "eu-west-2" : ""}</LocationConstraint>` };
    if (q.startsWith("policyStatus")) return bucket === "public-photos" ? { status: 200, body: `<PolicyStatus><IsPublic>true</IsPublic></PolicyStatus>` } : { status: 404, body: `<Error><Code>NoSuchBucketPolicy</Code></Error>` };
    if (q.startsWith("acl")) return { status: 200, body: `<AccessControlPolicy><AccessControlList><Grant><Grantee><ID>owner</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList></AccessControlPolicy>` };
    if (q.startsWith("publicAccessBlock")) return bucket === "private-data" ? { status: 200, body: `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>` } : { status: 404, body: `<Error><Code>NoSuchPublicAccessBlockConfiguration</Code></Error>` };
  }
  if (service === "cloudtrail") return { status: 200, body: JSON.stringify(target.endsWith("DescribeTrails") ? { trailList: [] } : {}) };
  return err("UnknownOperation", 400);
}

let aws: Server, proc: ChildProcess, base = "", dataDir = "";
before(async () => {
  aws = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const auth = String(req.headers.authorization ?? "");
      const m = /^AWS4-HMAC-SHA256 Credential=([^/]+)\/\d{8}\/([\w-]+)\/([\w-]+)\/aws4_request, SignedHeaders=[\w;-]+, Signature=[0-9a-f]{64}$/.exec(auth);
      if (!m || !req.headers["x-amz-date"]) { res.writeHead(403); return res.end(err("IncompleteSignature").body); }
      const [service, region, ...rest] = (req.url ?? "").replace(/^\/__aws\//, "").split("/");
      // Signed for the service and region it calls, as AWS requires.
      if (m[3] !== service || m[2] !== region) { res.writeHead(403); return res.end(err("SignatureDoesNotMatch").body); }
      const r = answer(service, region, "/" + rest.join("/"), new URLSearchParams(body), m[1], String(req.headers["x-amz-target"] ?? ""), String(req.headers["x-amz-security-token"] ?? ""));
      res.writeHead(r.status, { "content-type": service === "cloudtrail" ? "application/x-amz-json-1.1" : "text/xml" });
      res.end(r.body);
    });
  });
  await new Promise<void>((r) => aws.listen(0, "127.0.0.1", r));
  dataDir = mkdtempSync(join(tmpdir(), "ls-cloud-"));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "3600000", LUCENT_REQUIRE_2FA: "0", LUCENT_AWS_ENDPOINT: `http://127.0.0.1:${(aws.address() as any).port}`, LUCENT_AWS_ACCESS_KEY_ID: PLATFORM.accessKeyId, LUCENT_AWS_SECRET_ACCESS_KEY: PLATFORM.secretAccessKey };
  delete env.LUCENT_LIMITS; delete env.LUCENT_SECRETS_KEY;
  proc = spawn(process.execPath, [...process.execArgv, join(import.meta.dirname, "..", "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); aws?.close(); rmSync(dataDir, { recursive: true, force: true }); });

async function call(path: string, method = "GET", body?: unknown, cookie = "") {
  const r = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const raw = await r.text();
  let data: any = null; try { data = JSON.parse(raw); } catch { /* text */ }
  return { status: r.status, data, raw, cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}

test("AWS: connect read-only, assess, findings tracked, key never shown or stored in clear", async () => {
  const me = (await call("/api/signup", "POST", { name: "Ngozi", email: "ngozi@example.com", password: "Ngozi-Long-Password-1" })).cookie;
  const connect = (k: object, extra: object = {}) => call("/api/v1/cloud/aws", "POST", { ...k, authorized: true, ...extra }, me);

  assert.equal((await call("/api/v1/cloud/aws", "POST", { ...GOOD }, me)).status, 400, "permission must be confirmed");
  assert.match((await connect({ accessKeyId: "nope", secretAccessKey: GOOD.secretAccessKey })).data.error, /access key ID/);
  assert.match((await connect({ accessKeyId: "AKIAUNKNOWNUNKNOWN12", secretAccessKey: GOOD.secretAccessKey })).data.error, /does not recognise/);
  assert.match((await connect(ROOT)).data.error, /root user/, "root keys are refused");
  assert.equal((await connect(GOOD, { regions: "mars-1" })).status, 400);
  const c = await connect(GOOD, { name: "Production" });
  assert.equal(c.status, 200);
  const asset = c.data.asset;
  assert.equal(asset.target, `aws:${ACCOUNT}`);
  assert.equal(asset.cloud.keyHint, "AKIA…1234");
  assert.equal((await connect(GOOD)).status, 409, "one connection per account");

  // The secret never comes back, and is not in the database in clear.
  for (const p of ["/api/assets", `/api/assets/${asset.id}`, "/api/activity"]) assert.ok(!(await call(p, "GET", undefined, me)).raw.includes(GOOD.secretAccessKey), p);
  assert.ok(readdirSync(dataDir).includes("secrets.key"));
  const db = new DatabaseSync(join(dataDir, "lucent.db"));
  const stored = db.prepare("SELECT value FROM asset_secrets WHERE asset_id = ?").get(asset.id) as { value: string };
  assert.match(stored.value, /^v1\./);
  assert.ok(!stored.value.includes(GOOD.secretAccessKey) && !stored.value.includes(GOOD.accessKeyId));
  const ledger = (await call("/api/v1/ledger?action=cloud.connected", "GET", undefined, me)).data.entries;
  assert.equal(ledger.length, 1);
  assert.ok(!JSON.stringify(ledger).includes(GOOD.secretAccessKey));

  // An assessment: every check, read-only, with the refused one reported as not checked.
  calls.length = 0;
  const scan = await call(`/api/assets/${asset.id}/scan`, "POST", { authorized: true }, me);
  assert.equal(scan.status, 200);
  const rules = scan.data.asset.findings.map((f: any) => `${f.rule}@${f.location ?? ""}`);
  const has = (r: string, loc?: string) => rules.some((x: string) => x.startsWith(r + "@") && (!loc || x.includes(loc)));
  assert.ok(has("cloud.aws.root-no-mfa"));
  assert.ok(!has("cloud.aws.root-access-keys"));
  assert.ok(has("cloud.aws.no-password-policy"));
  assert.ok(has("cloud.aws.user-no-mfa", "user/ada"));
  assert.ok(!has("cloud.aws.user-no-mfa", "deploy-bot"), "no console password, so no MFA finding");
  assert.ok(has("cloud.aws.old-access-key", "user/ada"));
  assert.ok(!has("cloud.aws.old-access-key", "deploy-bot"));
  assert.ok(has("cloud.aws.sg-open-admin-port", "eu-west-2/sg-0abc"));
  assert.ok(!has("cloud.aws.sg-open-admin-port", "sg-0def"), "a private range is not the internet");
  assert.ok(has("cloud.aws.ebs-default-unencrypted", "us-east-1"));
  assert.ok(has("cloud.aws.s3-public-policy", "public-photos"));
  assert.ok(!has("cloud.aws.s3-public-policy", "private-data"));
  assert.ok(has("cloud.aws.s3-no-public-block", "public-photos"));
  assert.ok(!has("cloud.aws.s3-no-public-block", "private-data"));
  assert.ok(has("cloud.aws.no-cloudtrail"));
  const denied = scan.data.asset.findings.find((f: any) => f.rule === "cloud.aws.not-permitted");
  assert.match(denied.evidence, /eu-west-2.*GetEbsEncryptionByDefault/);
  assert.equal(scan.data.asset.shield, "exposed");
  assert.ok(calls.every((x) => /:(Get|List|Describe)|^s3:|^s3control:/.test(x)), `only reads: ${calls.filter((x) => !/:(Get|List|Describe)|^s3:|^s3control:/.test(x))}`);
  assert.ok(calls.includes("s3:eu-west-2:/public-photos?policyStatus") || calls.some((x) => x.startsWith("s3:eu-west-2")), "bucket checks go to the bucket's region");

  // Findings, the report, the inventory.
  const f = (await call("/api/v1/findings?status=active", "GET", undefined, me)).data.findings;
  assert.ok(f.some((x: any) => x.rule === "cloud.aws.s3-public-policy" && x.severity === "critical"));
  const report = await call(`/api/assets/${asset.id}/report?format=md`, "GET", undefined, me);
  assert.match(report.raw, /Cloud configuration \(read-only\)/);
  assert.ok(!report.raw.includes(GOOD.secretAccessKey));
  assert.equal((await call(`/api/assets/${asset.id}`, "GET", undefined, me)).data.asset.cloud.inventory.buckets, 2);

  // Replacing the key: only with one for the same account. Regions can be narrowed.
  assert.match((await call(`/api/v1/cloud/${asset.id}/credentials`, "POST", OTHER, me)).data.error, /belongs to account 999988887777/);
  assert.equal((await call(`/api/v1/cloud/${asset.id}`, "PATCH", { regions: "us-east-1" }, me)).status, 200);
  calls.length = 0;
  await call(`/api/assets/${asset.id}/scan`, "POST", { authorized: true }, me);
  assert.ok(!calls.some((x) => x.startsWith("ec2:eu-west-2")), "only the chosen regions");

  // Another organisation cannot touch it; deleting removes the key.
  const other = (await call("/api/signup", "POST", { name: "Femi", email: "femi@example.com", password: "Femi-Long-Password-1" })).cookie;
  assert.equal((await call(`/api/v1/cloud/${asset.id}`, "PATCH", { regions: "" }, other)).status, 404);
  assert.equal((await call(`/api/assets/${asset.id}`, "DELETE", undefined, me)).status, 200);
  assert.equal((db.prepare("SELECT COUNT(*) AS n FROM asset_secrets").get() as { n: number }).n, 0);
  db.close();
});

test("AWS without a key: a role locked to the organisation's external ID; moving a key-based account to a role deletes the key", async () => {
  const me = (await call("/api/signup", "POST", { name: "Tunde", email: "tunde@example.com", password: "Tunde-Long-Password-1" })).cookie;
  const setup = (await call("/api/v1/cloud/aws/setup", "GET", undefined, me)).data;
  assert.equal(setup.available, true);
  assert.equal(setup.lucentAccount, "444455556666");
  assert.match(setup.externalId, /^lucent-[A-Za-z0-9_-]{24}$/);
  assert.equal((await call("/api/v1/cloud/aws/setup", "GET", undefined, me)).data.externalId, setup.externalId, "the same code every time");
  assert.equal(setup.trust.Statement[0].Condition.StringEquals["sts:ExternalId"], setup.externalId);
  assert.equal(setup.template.Resources.LucentShieldAudit.Properties.ManagedPolicyArns[0], "arn:aws:iam::aws:policy/SecurityAudit");
  // Another organisation gets a different code.
  const other = (await call("/api/signup", "POST", { name: "Kemi", email: "kemi@example.com", password: "Kemi-Long-Password-1" })).cookie;
  assert.notEqual((await call("/api/v1/cloud/aws/setup", "GET", undefined, other)).data.externalId, setup.externalId);

  // Start with a key, then move to the role.
  const keyed = (await call("/api/v1/cloud/aws", "POST", { ...GOOD, authorized: true }, me)).data.asset;
  state.externalId = setup.externalId;
  assert.match((await call(`/api/v1/cloud/${keyed.id}/role`, "POST", { roleArn: `arn:aws:iam::${ACCOUNT}:role/SomethingElse` }, me)).data.error, /would not let Lucent Shield use this role/);
  assert.match((await call(`/api/v1/cloud/${keyed.id}/role`, "POST", { roleArn: "arn:aws:iam::999988887777:role/LucentShieldAudit" }, me)).data.error, /not 111122223333/);
  // The role trusts only this organisation's code: another organisation's code is refused.
  state.externalId = "lucent-someone-elses-code-000000";
  assert.equal((await call(`/api/v1/cloud/${keyed.id}/role`, "POST", { roleArn: `arn:aws:iam::${ACCOUNT}:role/LucentShieldAudit` }, me)).status, 400);
  state.externalId = setup.externalId;
  const moved = await call(`/api/v1/cloud/${keyed.id}/role`, "POST", { roleArn: `arn:aws:iam::${ACCOUNT}:role/LucentShieldAudit` }, me);
  assert.equal(moved.status, 200);
  const db = new DatabaseSync(join(dataDir, "lucent.db"));
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM asset_secrets WHERE asset_id = ?").get(keyed.id)!.n, 0, "the key is deleted");
  assert.equal((await call(`/api/assets/${keyed.id}`, "GET", undefined, me)).data.asset.cloud.method, "role");

  // Each assessment steps into the role for an hour; nothing is stored.
  calls.length = 0;
  const scan = await call(`/api/assets/${keyed.id}/scan`, "POST", { authorized: true }, me);
  assert.equal(scan.status, 200);
  assert.ok(calls.includes("sts:us-east-1:AssumeRole"));
  assert.ok(scan.data.asset.findings.some((f: any) => f.rule === "cloud.aws.s3-public-policy"));
  assert.ok(!scan.data.asset.findings.some((f: any) => f.rule === "scan.failed"));
  assert.equal((await call("/api/v1/ledger?action=cloud.moved-to-role", "GET", undefined, me)).data.entries.length, 1);

  // Connecting straight with a role, in an organisation that has none yet.
  await call(`/api/assets/${keyed.id}`, "DELETE", undefined, me);
  const fresh = await call("/api/v1/cloud/aws/role", "POST", { roleArn: `arn:aws:iam::${ACCOUNT}:role/LucentShieldAudit`, authorized: true, name: "Prod (role)" }, me);
  assert.equal(fresh.status, 200);
  assert.equal(fresh.data.asset.cloud.method, "role");
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM asset_secrets").get()!.n, 0);
  assert.equal((await call("/api/v1/cloud/aws/role", "POST", { roleArn: `arn:aws:iam::${ACCOUNT}:role/LucentShieldAudit`, authorized: true }, me)).status, 409);
  db.close();
});
