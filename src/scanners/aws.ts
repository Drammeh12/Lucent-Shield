/**
 * Amazon Web Services: a read-only review of an account's security settings.
 *
 * Lucent Shield signs its own requests (AWS Signature Version 4, checked
 * against AWS's published test suite) and calls only read actions covered by
 * the AWS managed policy SecurityAudit: sts:GetCallerIdentity,
 * iam:GetAccountSummary, iam:GetAccountPasswordPolicy, iam:ListUsers,
 * iam:GetLoginProfile, iam:ListMFADevices, iam:ListAccessKeys,
 * ec2:DescribeRegions, ec2:DescribeSecurityGroups,
 * ec2:GetEbsEncryptionByDefault, s3:ListAllMyBuckets, s3:GetBucketLocation,
 * s3:GetBucketPolicyStatus, s3:GetBucketPublicAccessBlock, s3:GetBucketAcl,
 * s3:GetAccountPublicAccessBlock, cloudtrail:DescribeTrails,
 * cloudtrail:GetTrailStatus. It never changes anything.
 *
 * A check the credentials are not allowed to make is reported as such, never
 * as a pass.
 */
import { createHash, createHmac } from "node:crypto";
import type { Finding, ScanResult } from "../types.ts";

export interface AwsCredentials { accessKeyId: string; secretAccessKey: string; sessionToken?: string }
type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/* ---------------- Signature Version 4 ---------------- */

const sha256 = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");
const hmac = (k: Buffer | string, s: string) => createHmac("sha256", k).update(s).digest();
/** RFC 3986 encoding, as SigV4 requires (encodeURIComponent leaves !'()* alone). */
const enc = (s: string) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
export const amzDate = (d: Date) => d.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");

/** Signs a request in place: adds x-amz-date (and the token, and the payload hash for S3) and Authorization. */
export function signV4(req: { method: string; url: string; headers: Record<string, string>; body?: string }, cred: AwsCredentials, region: string, service: string, now = new Date()): Record<string, string> {
  const u = new URL(req.url);
  const date = amzDate(now);
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers)) headers[k.toLowerCase()] = v;
  headers["host"] = u.host;
  headers["x-amz-date"] = date;
  if (cred.sessionToken) headers["x-amz-security-token"] = cred.sessionToken;
  const payloadHash = sha256(req.body ?? "");
  if (service === "s3" || service === "s3control") headers["x-amz-content-sha256"] = payloadHash;
  const names = Object.keys(headers).sort();
  const canonicalHeaders = names.map((n) => `${n}:${String(headers[n]).trim().replace(/\s+/g, " ")}\n`).join("");
  const signedHeaders = names.join(";");
  const query = [...u.searchParams.entries()].map(([k, v]) => [enc(k), enc(v)]).sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : 1) : a[0] < b[0] ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join("&");
  const canonical = [req.method, u.pathname || "/", query, canonicalHeaders, signedHeaders, payloadHash].join("\n");
  const scope = `${date.slice(0, 8)}/${region}/${service}/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", date, scope, sha256(canonical)].join("\n");
  const key = hmac(hmac(hmac(hmac("AWS4" + cred.secretAccessKey, date.slice(0, 8)), region), service), "aws4_request");
  const signature = createHmac("sha256", key).update(toSign).digest("hex");
  headers["authorization"] = `AWS4-HMAC-SHA256 Credential=${cred.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  delete headers["host"]; // fetch sets it
  return headers;
}

/* ---------------- a small XML reader (AWS answers are plain XML) ---------------- */

export interface X { name: string; children: X[]; text: string }
const ENT: Record<string, string> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };
const decode = (s: string) => s.replace(/&(#x[0-9a-f]+|#\d+|\w+);/gi, (m, e: string) => e[0] === "#" ? String.fromCodePoint(e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)) : ENT[e] ?? m);

export function parseXml(src: string): X {
  const root: X = { name: "#root", children: [], text: "" };
  const stack: X[] = [root];
  const re = /<!\[CDATA\[([\s\S]*?)\]\]>|<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<\/([\w:.-]+)\s*>|<([\w:.-]+)((?:\s+[^>]*?)?)(\/?)>|([^<]+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src))) {
    const top = stack[stack.length - 1];
    if (m[1] !== undefined) top.text += m[1];
    else if (m[2]) { if (stack.length > 1) stack.pop(); }
    else if (m[3]) {
      const node: X = { name: m[3].replace(/^.*:/, ""), children: [], text: "" };
      top.children.push(node);
      if (!m[5]) stack.push(node);
    } else if (m[6]) top.text += decode(m[6]);
  }
  return root;
}
/** Every descendant with this element name. */
export function all(n: X | undefined, name: string): X[] {
  const out: X[] = [];
  const walk = (x: X) => { for (const c of x.children) { if (c.name === name) out.push(c); walk(c); } };
  if (n) walk(n);
  return out;
}
export const first = (n: X | undefined, name: string) => all(n, name)[0];
export const text = (n: X | undefined, name: string) => first(n, name)?.text.trim() ?? "";
/** Direct children with this name (items of one list, not lists inside them). */
const kids = (n: X | undefined, name: string) => n?.children.filter((c) => c.name === name) ?? [];

/* ---------------- the client ---------------- */

export class AwsError extends Error {
  constructor(public code: string, message: string, public status: number) { super(message); }
}
const DENIED = /AccessDenied|UnauthorizedOperation|AuthorizationError|AccessDeniedException|NotAuthorized/;

export class Aws {
  calls = 0;
  constructor(private cred: AwsCredentials, private fetcher: Fetch = fetch, private endpoint = (process.env.LUCENT_AWS_ENDPOINT ?? "").trim().replace(/\/+$/, "")) {}

  /** The address for a service; a test endpoint replaces every AWS host. */
  url(service: string, region: string, path = "/", host?: string): string {
    if (this.endpoint) return `${this.endpoint}/__aws/${service}/${region}${host ? `/${host}` : ""}${path}`;
    const h = host ?? ({ sts: "sts.amazonaws.com", iam: "iam.amazonaws.com", s3: region === "us-east-1" ? "s3.amazonaws.com" : `s3.${region}.amazonaws.com` } as Record<string, string>)[service] ?? `${service}.${region}.amazonaws.com`;
    return `https://${h}${path}`;
  }

  private async send(service: string, region: string, url: string, method: string, headers: Record<string, string>, body?: string): Promise<{ status: number; body: string }> {
    if (++this.calls > 2000) throw new AwsError("TooManyCalls", "Stopped after 2,000 requests to keep the assessment bounded.", 0);
    const signed = signV4({ method, url, headers, body }, this.cred, region, service);
    let r: Response;
    try { r = await this.fetcher(url, { method, headers: signed, body, signal: AbortSignal.timeout(20_000), redirect: "manual" }); }
    catch (e) { throw new AwsError("Network", `Could not reach AWS (${e instanceof Error ? e.message : String(e)}).`, 0); }
    return { status: r.status, body: await r.text() };
  }
  private fail(status: number, body: string, json = false): never {
    let code = "Error", message = `AWS answered ${status}.`;
    if (json) { try { const j = JSON.parse(body); code = String(j.__type ?? j.code ?? code).replace(/^.*#/, ""); message = String(j.message ?? j.Message ?? message); } catch { /* keep */ } }
    else { const x = parseXml(body); code = text(x, "Code") || code; message = text(x, "Message") || message; }
    throw new AwsError(code, message, status);
  }

  /** The query APIs (STS, IAM, EC2): a signed form POST answered in XML. */
  async query(service: string, region: string, params: Record<string, string>): Promise<X> {
    const body = new URLSearchParams(params).toString();
    const r = await this.send(service, region, this.url(service, region), "POST", { "content-type": "application/x-www-form-urlencoded; charset=utf-8" }, body);
    if (r.status >= 300) this.fail(r.status, r.body);
    return parseXml(r.body);
  }
  /** The JSON APIs (CloudTrail). */
  async json(service: string, region: string, target: string, payload: object): Promise<any> {
    const r = await this.send(service, region, this.url(service, region), "POST", { "content-type": "application/x-amz-json-1.1", "x-amz-target": target }, JSON.stringify(payload));
    if (r.status >= 300) this.fail(r.status, r.body, true);
    return JSON.parse(r.body || "{}");
  }
  /** S3's REST API. Bucket names with dots use path-style addresses so TLS still matches. */
  async s3(region: string, bucket: string | null, query: string, extraHeaders: Record<string, string> = {}, service = "s3", host?: string): Promise<X> {
    const s3host = region === "us-east-1" ? "s3.amazonaws.com" : `s3.${region}.amazonaws.com`;
    let url: string;
    if (host) url = this.endpoint ? `${this.endpoint}/__aws/${service}/${region}/${query}` : `https://${host}/${query}`;
    else if (!bucket) url = this.url("s3", region, "/");
    else if (this.endpoint) url = `${this.endpoint}/__aws/s3/${region}/${enc(bucket)}?${query}`;
    else if (bucket.includes(".")) url = `https://${s3host}/${enc(bucket)}?${query}`;
    else url = `https://${bucket}.${s3host}/?${query}`;
    const r = await this.send(service, region, url, "GET", extraHeaders);
    if (r.status >= 300) this.fail(r.status, r.body);
    return parseXml(r.body);
  }
}

/* ---------------- the checks ---------------- */

const SENSITIVE_PORTS: Record<number, string> = { 22: "SSH", 3389: "Remote Desktop", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 2375: "Docker API", 5984: "CouchDB", 23: "Telnet", 445: "SMB" };
const DAY = 86_400_000;

export interface AwsScanOptions { regions?: string[]; fetcher?: Fetch; maxUsers?: number; maxBuckets?: number }
export interface AwsIdentity { accountId: string; arn: string; userId: string }

export async function whoAmI(cred: AwsCredentials, fetcher: Fetch = fetch): Promise<AwsIdentity> {
  const x = await new Aws(cred, fetcher).query("sts", "us-east-1", { Action: "GetCallerIdentity", Version: "2011-06-15" });
  return { accountId: text(x, "Account"), arn: text(x, "Arn"), userId: text(x, "UserId") };
}

/**
 * Steps into a customer's role for one hour. The role trusts Lucent Shield's
 * AWS account only when this organisation's external ID is given, so no other
 * customer of Lucent Shield can point it at someone else's account.
 */
export async function assumeRole(platform: AwsCredentials, roleArn: string, externalId: string, sessionName: string, fetcher: Fetch = fetch): Promise<AwsCredentials & { expiration: string }> {
  const x = await new Aws(platform, fetcher).query("sts", "us-east-1", { Action: "AssumeRole", Version: "2011-06-15", RoleArn: roleArn, ExternalId: externalId, RoleSessionName: sessionName.replace(/[^\w+=,.@-]/g, "-").slice(0, 64), DurationSeconds: "3600" });
  const c = first(x, "Credentials");
  if (!c) throw new AwsError("NoCredentials", "AWS did not return credentials for the role.", 0);
  return { accessKeyId: text(c, "AccessKeyId"), secretAccessKey: text(c, "SecretAccessKey"), sessionToken: text(c, "SessionToken"), expiration: text(c, "Expiration") };
}

export async function scanAws(cred: AwsCredentials, opts: AwsScanOptions = {}): Promise<ScanResult & { inventory: { regions: string[]; users: number; buckets: number; securityGroups: number; trails: number } }> {
  const startedAt = new Date().toISOString();
  const aws = new Aws(cred, opts.fetcher);
  const findings: Finding[] = [];
  const inventory = { regions: [] as string[], users: 0, buckets: 0, securityGroups: 0, trails: 0 };
  const add = (f: Omit<Finding, "category">) => findings.push({ category: "cloud", ...f });
  const denied: string[] = [];
  /** Runs one check; a refusal is noted, never treated as a pass. */
  const step = async (what: string, action: string, fn: () => Promise<void>) => {
    try { await fn(); }
    catch (e) {
      if (e instanceof AwsError && DENIED.test(e.code)) denied.push(`${what} (${action})`);
      else add({ rule: "cloud.aws.check-failed", severity: "info", title: `Could not check ${what}`, detail: `AWS answered: ${e instanceof Error ? e.message : String(e)}`, remediation: "Assess again later. If it keeps failing, check the access key is still active." });
    }
  };

  const me = await whoAmI(cred, opts.fetcher);
  const account = me.accountId;
  const target = `aws:${account}`;
  if (/:root$/.test(me.arn)) add({ rule: "cloud.aws.root-credentials-used", severity: "critical", location: me.arn, title: "Lucent Shield was given the root user's access key", detail: "The access key belongs to the account's root user, which can do anything, including closing the account. It should never have an access key.", remediation: "Delete the root user's access keys. Create an IAM user (or role) with only the SecurityAudit policy for Lucent Shield, and connect again with that." });

  // Identity: the root user, passwords, people.
  await step("the root user", "iam:GetAccountSummary", async () => {
    const x = await aws.query("iam", "us-east-1", { Action: "GetAccountSummary", Version: "2010-05-08" });
    const map = Object.fromEntries(all(x, "entry").map((e) => [text(e, "key"), text(e, "value")]));
    if (map.AccountMFAEnabled === "0") add({ rule: "cloud.aws.root-no-mfa", severity: "critical", location: `arn:aws:iam::${account}:root`, title: "The root user has no multi-factor authentication", detail: "Anyone with the root password controls the whole account and its bills. Without MFA, a leaked or guessed password is enough.", remediation: "Sign in as root, open Security credentials and assign an MFA device (a hardware key or an authenticator app)." });
    if (map.AccountAccessKeysPresent === "1") add({ rule: "cloud.aws.root-access-keys", severity: "critical", location: `arn:aws:iam::${account}:root`, title: "The root user has access keys", detail: "Root access keys give unlimited, programmatic control of the account. A leaked key cannot be limited.", remediation: "Delete the root user's access keys and use IAM users or roles with only the permissions they need." });
  });
  await step("the password policy", "iam:GetAccountPasswordPolicy", async () => {
    try {
      const x = await aws.query("iam", "us-east-1", { Action: "GetAccountPasswordPolicy", Version: "2010-05-08" });
      const min = Number(text(x, "MinimumPasswordLength") || 0);
      if (min && min < 14) add({ rule: "cloud.aws.password-policy-weak", severity: "low", location: `arn:aws:iam::${account}`, title: `IAM passwords can be as short as ${min} characters`, detail: "Short passwords are easier to guess.", remediation: "Set the minimum length to at least 14 in the account password policy." });
    } catch (e) {
      if (e instanceof AwsError && e.code === "NoSuchEntity") add({ rule: "cloud.aws.no-password-policy", severity: "medium", location: `arn:aws:iam::${account}`, title: "No password policy for IAM users", detail: "IAM users can set any password, including very short ones.", remediation: "In IAM, Account settings, set a password policy: at least 14 characters." });
      else throw e;
    }
  });
  await step("IAM users", "iam:ListUsers", async () => {
    const users: { name: string; arn: string }[] = [];
    let marker = "";
    do {
      const x = await aws.query("iam", "us-east-1", { Action: "ListUsers", Version: "2010-05-08", MaxItems: "100", ...(marker ? { Marker: marker } : {}) });
      for (const m of all(first(x, "Users"), "member")) users.push({ name: text(m, "UserName"), arn: text(m, "Arn") });
      marker = text(x, "IsTruncated") === "true" ? text(x, "Marker") : "";
    } while (marker && users.length < (opts.maxUsers ?? 200));
    inventory.users = users.length;
    for (const u of users.slice(0, opts.maxUsers ?? 200)) {
      let hasConsole = true;
      await step(`${u.name}'s console password`, "iam:GetLoginProfile", async () => {
        try { await aws.query("iam", "us-east-1", { Action: "GetLoginProfile", Version: "2010-05-08", UserName: u.name }); }
        catch (e) { if (e instanceof AwsError && e.code === "NoSuchEntity") hasConsole = false; else throw e; }
      });
      if (hasConsole) await step(`${u.name}'s MFA`, "iam:ListMFADevices", async () => {
        const x = await aws.query("iam", "us-east-1", { Action: "ListMFADevices", Version: "2010-05-08", UserName: u.name });
        if (!all(first(x, "MFADevices"), "member").length) add({ rule: "cloud.aws.user-no-mfa", severity: "high", location: u.arn, title: `${u.name} signs in to the console without MFA`, detail: "This IAM user has a console password and no MFA device, so a stolen password is enough to use their permissions.", remediation: `Assign an MFA device to ${u.name}, or require MFA with an IAM policy for everyone with console access.` });
      });
      await step(`${u.name}'s access keys`, "iam:ListAccessKeys", async () => {
        const x = await aws.query("iam", "us-east-1", { Action: "ListAccessKeys", Version: "2010-05-08", UserName: u.name });
        for (const k of all(first(x, "AccessKeyMetadata"), "member")) {
          const age = (Date.now() - Date.parse(text(k, "CreateDate"))) / DAY;
          if (text(k, "Status") === "Active" && age > 90) add({ rule: "cloud.aws.old-access-key", severity: "medium", location: u.arn, evidence: `${text(k, "AccessKeyId").slice(0, 8)}… created ${text(k, "CreateDate").slice(0, 10)}`, title: `${u.name} has an access key older than 90 days`, detail: `An active key ${Math.floor(age)} days old. The longer a key lives, the more places it may have leaked to.`, remediation: "Create a new key, move whatever uses the old one, then deactivate and delete the old key." });
        }
      });
    }
  });

  // Regions, then the network and storage in each.
  let regions: string[] = [];
  await step("the enabled regions", "ec2:DescribeRegions", async () => {
    const x = await aws.query("ec2", "us-east-1", { Action: "DescribeRegions", Version: "2016-11-15" });
    regions = all(x, "regionName").map((r) => r.text.trim()).filter(Boolean);
  });
  if (opts.regions?.length) regions = regions.length ? regions.filter((r) => opts.regions!.includes(r)) : opts.regions;
  if (!regions.length) regions = ["us-east-1"];
  inventory.regions = regions;

  for (const region of regions) {
    await step(`security groups in ${region}`, "ec2:DescribeSecurityGroups", async () => {
      let token = "";
      do {
        const x = await aws.query("ec2", region, { Action: "DescribeSecurityGroups", Version: "2016-11-15", MaxResults: "1000", ...(token ? { NextToken: token } : {}) });
        for (const g of kids(first(x, "securityGroupInfo"), "item")) {
          inventory.securityGroups++;
          const id = text(g, "groupId"), name = text(g, "groupName");
          for (const p of kids(first(g, "ipPermissions"), "item")) {
            const world = [...all(first(p, "ipRanges"), "cidrIp"), ...all(first(p, "ipv6Ranges"), "cidrIpv6")].some((c) => c.text.trim() === "0.0.0.0/0" || c.text.trim() === "::/0");
            if (!world) continue;
            const proto = text(p, "ipProtocol"), from = Number(text(p, "fromPort") || 0), to = Number(text(p, "toPort") || 65535);
            const loc = `${region}/${id}${name ? ` (${name})` : ""}`;
            if (proto === "-1") { add({ rule: "cloud.aws.sg-open-all", severity: "high", location: loc, title: `Security group ${name || id} allows all traffic from the internet`, detail: "Every port and protocol is open to any address. Anything attached to this group can be reached by anyone.", remediation: "Remove the 0.0.0.0/0 (and ::/0) rule for all traffic, and allow only the ports and sources that are needed." }); continue; }
            const exposed = Object.entries(SENSITIVE_PORTS).filter(([port]) => +port >= from && +port <= to);
            if (exposed.length) add({ rule: "cloud.aws.sg-open-admin-port", severity: "high", location: loc, evidence: `${proto.toUpperCase()} ${from === to ? from : `${from}-${to}`} from anywhere`, title: `${exposed.map(([, n]) => n).slice(0, 3).join(", ")} open to the internet in ${name || id}`, detail: "Remote administration and database ports open to every address are found by scanners within minutes and attacked with password guessing and known exploits.", remediation: "Allow these ports only from your own addresses or through a VPN or Session Manager, never from 0.0.0.0/0 or ::/0." });
          }
        }
        token = text(x, "nextToken");
      } while (token);
    });
    await step(`default disk encryption in ${region}`, "ec2:GetEbsEncryptionByDefault", async () => {
      const x = await aws.query("ec2", region, { Action: "GetEbsEncryptionByDefault", Version: "2016-11-15" });
      if (text(x, "ebsEncryptionByDefault") === "false") add({ rule: "cloud.aws.ebs-default-unencrypted", severity: "low", location: region, title: `New disks in ${region} are not encrypted by default`, detail: "Disks (EBS volumes) and their snapshots created here are unencrypted unless someone remembers to ask.", remediation: `In the EC2 console for ${region}, Settings, turn on "Always encrypt new EBS volumes".` });
    });
  }

  // Storage: public buckets.
  let accountBlocksAll = false;
  await step("the account's public-access block", "s3:GetAccountPublicAccessBlock", async () => {
    try {
      const x = await aws.s3("us-east-1", null, "v20180820/configuration/publicAccessBlock", { "x-amz-account-id": account }, "s3control", `${account}.s3-control.us-east-1.amazonaws.com`);
      accountBlocksAll = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"].every((k) => text(x, k) === "true");
    } catch (e) { if (!(e instanceof AwsError && e.code === "NoSuchPublicAccessBlockConfiguration")) throw e; }
  });
  await step("storage buckets", "s3:ListAllMyBuckets", async () => {
    const x = await aws.s3("us-east-1", null, "");
    const buckets = all(first(x, "Buckets"), "Bucket").map((b) => text(b, "Name")).filter(Boolean);
    inventory.buckets = buckets.length;
    for (const b of buckets.slice(0, opts.maxBuckets ?? 200)) {
      let region = "us-east-1";
      await step(`the region of bucket ${b}`, "s3:GetBucketLocation", async () => {
        const l = await aws.s3("us-east-1", b, "location");
        region = text(l, "LocationConstraint") || "us-east-1";
        if (region === "EU") region = "eu-west-1";
      });
      let publicFound = false;
      await step(`bucket ${b}'s policy`, "s3:GetBucketPolicyStatus", async () => {
        try {
          const s = await aws.s3(region, b, "policyStatus");
          if (text(s, "IsPublic") === "true") { publicFound = true; add({ rule: "cloud.aws.s3-public-policy", severity: "critical", location: `s3://${b}`, title: `Bucket ${b} is public`, detail: "Its bucket policy lets anyone on the internet read (or more) its contents. Public buckets are a leading cause of data leaks.", remediation: `If the bucket is not meant to be a public website, remove the public statements from its policy and turn on Block Public Access. Serve public files through CloudFront instead.` }); }
        } catch (e) { if (!(e instanceof AwsError && e.code === "NoSuchBucketPolicy")) throw e; }
      });
      await step(`bucket ${b}'s access list`, "s3:GetBucketAcl", async () => {
        const a = await aws.s3(region, b, "acl");
        const open = all(a, "Grant").filter((g) => /global\/AllUsers|global\/AuthenticatedUsers/.test(text(g, "URI")));
        if (open.length && !publicFound && !accountBlocksAll) add({ rule: "cloud.aws.s3-public-acl", severity: "critical", location: `s3://${b}`, evidence: open.map((g) => `${text(g, "URI").replace(/.*\//, "")}: ${text(g, "Permission")}`).join(", "), title: `Bucket ${b} grants access to everyone`, detail: "Its access list gives rights to all internet users (or to every AWS account).", remediation: "Remove the AllUsers and AuthenticatedUsers grants and turn on Block Public Access for the bucket." });
      });
      if (!accountBlocksAll) await step(`bucket ${b}'s public-access block`, "s3:GetBucketPublicAccessBlock", async () => {
        try {
          const p = await aws.s3(region, b, "publicAccessBlock");
          if (!["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"].every((k) => text(p, k) === "true")) add({ rule: "cloud.aws.s3-no-public-block", severity: "medium", location: `s3://${b}`, title: `Bucket ${b} can be made public by mistake`, detail: "Block Public Access is not fully on for this bucket or for the account, so a single policy or ACL change can expose it.", remediation: "Turn on all four Block Public Access settings for the account (or at least this bucket) unless it must be public." });
        } catch (e) {
          if (e instanceof AwsError && e.code === "NoSuchPublicAccessBlockConfiguration") add({ rule: "cloud.aws.s3-no-public-block", severity: "medium", location: `s3://${b}`, title: `Bucket ${b} can be made public by mistake`, detail: "Neither the account nor this bucket has Block Public Access, so a single policy or ACL change can expose it.", remediation: "Turn on all four Block Public Access settings for the account (or at least this bucket) unless it must be public." });
          else throw e;
        }
      });
    }
  });

  // Audit trail.
  await step("CloudTrail", "cloudtrail:DescribeTrails", async () => {
    const t = await aws.json("cloudtrail", "us-east-1", "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.DescribeTrails", { includeShadowTrails: true });
    const trails: any[] = t.trailList ?? [];
    inventory.trails = trails.length;
    let logging = false;
    for (const tr of trails.filter((x) => x.IsMultiRegionTrail)) {
      await step(`trail ${tr.Name}`, "cloudtrail:GetTrailStatus", async () => {
        const s = await aws.json("cloudtrail", tr.HomeRegion || "us-east-1", "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.GetTrailStatus", { Name: tr.TrailARN || tr.Name });
        if (s.IsLogging) logging = true;
      });
    }
    if (!logging) add({ rule: "cloud.aws.no-cloudtrail", severity: "high", location: `aws:${account}`, title: "No CloudTrail trail is recording every region", detail: "Without a multi-region trail that is logging, there is no lasting record of who did what in the account, which makes an incident very hard to investigate.", remediation: "Create a CloudTrail trail that applies to all regions, logs to an S3 bucket in a separate, locked-down account if you can, and keep it on." });
  });

  if (denied.length) add({ rule: "cloud.aws.not-permitted", severity: "info", location: me.arn, title: `${denied.length} ${denied.length === 1 ? "check was" : "checks were"} not allowed`, evidence: denied.slice(0, 12).join("; ") + (denied.length > 12 ? "; …" : ""), detail: "The access key Lucent Shield was given cannot read these settings, so they were not checked. They are not counted as passed.", remediation: "Attach the AWS managed policy SecurityAudit (read-only) to the IAM user or role Lucent Shield uses." });
  add({ rule: "scan.coverage", severity: "info", location: target, title: "What was checked", detail: `${inventory.users} IAM users, ${inventory.regions.length} regions (${inventory.securityGroups} security groups), ${inventory.buckets} storage buckets and ${inventory.trails} CloudTrail trails, with ${aws.calls} read-only requests.`, remediation: "Nothing to do." });

  return { tool: "Lucent Shield", version: "", target, mode: "cloud", startedAt, finishedAt: new Date().toISOString(), filesScanned: 0, findings, inventory };
}
