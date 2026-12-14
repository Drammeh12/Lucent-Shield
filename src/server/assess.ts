// One way to assess any asset: the engine for code, sites and artifacts; the
// cloud provider's read-only API, with the access stored for it, for cloud accounts.
import { runScan, VERSION } from "../engine.ts";
import { scanAws, AwsError, type AwsCredentials } from "../scanners/aws.ts";
import { scanOptionsFor } from "./access.ts";
import { getSecret } from "./secrets.ts";
import { roleCredentials } from "./awsrole.ts";
import { scanAzure, AzureError, type AzureCredentials } from "../scanners/azure.ts";
import { scanGcp, GcpError, type GcpKey } from "../scanners/gcp.ts";
import { azureFederated, gcpFederated } from "./routes/cloud.ts";
import { store, type Asset } from "./store.ts";
import { compareScripts } from "../scanners/tamper.ts";
import type { ScanResult } from "../types.ts";

export async function assess(asset: Asset, userId?: string): Promise<ScanResult> {
  if (asset.kind !== "cloud") {
    const r = await runScan(asset.kind, asset.target, scanOptionsFor(userId ?? asset.ownerId));
    // A website: compare the outside scripts it loads with the last check (tamper watch).
    return asset.kind === "web" ? { ...r, findings: compareScripts(asset.findings, r.findings) } : r;
  }
  const now = new Date().toISOString();
  const fail = (title: string, detail: string, remediation: string): ScanResult => ({ tool: "Lucent Shield", version: VERSION, target: asset.target, mode: "cloud", startedAt: now, finishedAt: now, filesScanned: 0, findings: [{ rule: "scan.failed", severity: "info", category: "cloud", title, detail, remediation }] });
  if (asset.cloud?.provider === "azure" || asset.cloud?.provider === "gcp") {
    const f = asset.cloud.fed;
    const secret = asset.cloud.method === "federated" && f
      ? (asset.cloud.provider === "azure" ? azureFederated(asset.orgId!, f.tenantId!, f.clientId!) : gcpFederated(asset.orgId!, asset.cloud.accountId, f.provider!, f.serviceAccount!))
      : getSecret<any>(asset.id);
    if (!secret) return fail("No access stored for this account", "The credentials for this account were removed.", "Connect it again from Integrations.");
    try {
      const r = asset.cloud.provider === "azure" ? await scanAzure(secret as AzureCredentials, asset.cloud.accountId) : await scanGcp(secret as GcpKey);
      if (r.target !== asset.target) return fail("The credentials now point somewhere else", `They answer for ${r.target}, not ${asset.target}.`, "Connect it again.");
      const { inventory, ...result } = r;
      return { ...result, version: VERSION };
    } catch (e) {
      if ((e instanceof AzureError || e instanceof GcpError) && /invalid_client|invalid_grant|unauthorized|AADSTS|BadKey|SignInFailed/i.test(`${e.code} ${e.message}`)) return fail(`${asset.cloud.provider === "azure" ? "Microsoft" : "Google"} refused the credentials`, e.message, "The secret or key may have expired or been deleted. Replace it from the Integrations page.");
      return fail("The assessment could not finish", e instanceof Error ? e.message : String(e), "Assess again later.");
    }
  }
  let cred: AwsCredentials | null;
  if (asset.cloud?.method === "role" && asset.cloud.roleArn) {
    try { cred = await roleCredentials(store.org(asset.orgId!)!, asset.cloud.roleArn); }
    catch (e) { return fail("Lucent Shield could not use the role", e instanceof Error ? e.message : String(e), "Check the role still exists, trusts Lucent Shield's account and requires this organisation's external ID (shown on the Integrations page)."); }
  } else cred = getSecret<AwsCredentials>(asset.id);
  if (!cred) return fail("No access stored for this account", "The access key for this account was removed.", "Connect the account again from Integrations.");
  try {
    const r = await scanAws(cred, { regions: asset.cloud?.regions });
    // The account behind the key must still be the one that was connected.
    if (asset.cloud && r.target !== `aws:${asset.cloud.accountId}`) return fail("The access key now belongs to another account", `It answers for ${r.target}, not ${asset.target}.`, "Connect the account again with a key that belongs to it.");
    store.updateAsset(asset.id, (a) => { if (a.cloud) a.cloud.inventory = r.inventory; });
    const { inventory, ...result } = r;
    return { ...result, version: VERSION };
  } catch (e) {
    if (e instanceof AwsError && /InvalidClientTokenId|SignatureDoesNotMatch|ExpiredToken|AccessDenied/.test(e.code)) return fail("AWS refused the access key", `AWS answered: ${e.message}`, "The key may have been deleted, deactivated or rotated. Connect the account again with a working read-only key.");
    return fail("The assessment could not finish", e instanceof Error ? e.message : String(e), "Assess again later.");
  }
}
