/**
 * Connecting AWS without a stored key. Lucent Shield has its own AWS identity
 * (LUCENT_AWS_ACCESS_KEY_ID and LUCENT_AWS_SECRET_ACCESS_KEY, set by whoever
 * runs this installation). A customer creates a role in their account that
 * trusts Lucent Shield's account, requires their organisation's external ID,
 * and has only the SecurityAudit policy. Each assessment steps into that role
 * for an hour. The customer's account holds nothing Lucent Shield could lose.
 */
import { randomBytes } from "node:crypto";
import { assumeRole, whoAmI, type AwsCredentials } from "../scanners/aws.ts";
import { store, type Org } from "./store.ts";

export const ROLE_ARN = /^arn:aws:iam::(\d{12}):role\/[\w+=,.@\/-]{1,512}$/;

export function platformCredentials(): AwsCredentials | null {
  const accessKeyId = (process.env.LUCENT_AWS_ACCESS_KEY_ID ?? "").trim();
  const secretAccessKey = (process.env.LUCENT_AWS_SECRET_ACCESS_KEY ?? "").trim();
  return accessKeyId && secretAccessKey ? { accessKeyId, secretAccessKey } : null;
}

let account: { id: string; at: number } | null = null;
/** Lucent Shield's own AWS account number, for the customer's trust policy. */
export async function platformAccount(): Promise<string | null> {
  const set = (process.env.LUCENT_AWS_ACCOUNT_ID ?? "").trim();
  if (/^\d{12}$/.test(set)) return set;
  const cred = platformCredentials();
  if (!cred) return null;
  if (account && Date.now() - account.at < 3_600_000) return account.id;
  try { const me = await whoAmI(cred); account = { id: me.accountId, at: Date.now() }; return me.accountId; } catch { return null; }
}

export function externalIdFor(org: Org): string {
  if (org.awsExternalId) return org.awsExternalId;
  const id = `lucent-${randomBytes(18).toString("base64url")}`;
  store.updateOrg(org.id, (o) => { o.awsExternalId ??= id; });
  return store.org(org.id)!.awsExternalId!;
}

/** One-hour credentials for the customer's role. */
export async function roleCredentials(org: Org, roleArn: string): Promise<AwsCredentials> {
  const platform = platformCredentials();
  if (!platform) throw new Error("This installation has no AWS identity of its own, so it cannot use roles.");
  return assumeRole(platform, roleArn, externalIdFor(org), `lucent-shield-${org.id.slice(0, 8)}`);
}

/** What the customer creates: the trust policy, and the same as a CloudFormation template. */
export function setupFor(lucentAccount: string, externalId: string) {
  const trust = {
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${lucentAccount}:root` }, Action: "sts:AssumeRole", Condition: { StringEquals: { "sts:ExternalId": externalId } } }],
  };
  const template = {
    AWSTemplateFormatVersion: "2010-09-09",
    Description: "A read-only role for Lucent Shield to review this account's security settings. It can read settings (AWS managed policy SecurityAudit) and change nothing.",
    Resources: {
      LucentShieldAudit: {
        Type: "AWS::IAM::Role",
        Properties: { RoleName: "LucentShieldAudit", AssumeRolePolicyDocument: trust, ManagedPolicyArns: ["arn:aws:iam::aws:policy/SecurityAudit"], MaxSessionDuration: 3600 },
      },
    },
    Outputs: { RoleArn: { Description: "Paste this into Lucent Shield", Value: { "Fn::GetAtt": ["LucentShieldAudit", "Arn"] } } },
  };
  return { trust, template };
}
