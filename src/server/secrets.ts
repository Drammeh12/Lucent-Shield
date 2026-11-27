/**
 * Secrets the customer gives Lucent Shield (cloud access keys) are kept
 * encrypted with AES-256-GCM, in their own table, never in an asset's record,
 * and never sent back to the browser.
 *
 * The key comes from LUCENT_SECRETS_KEY (any long random string), else a file
 * created once in the data directory (readable by the server only). Keep the
 * key apart from the database: either one alone reveals nothing.
 */
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { db, DATA_DIR } from "./db.ts";

let cached: Buffer | null = null;
function key(): Buffer {
  if (cached) return cached;
  const env = (process.env.LUCENT_SECRETS_KEY ?? "").trim();
  if (env) return (cached = createHash("sha256").update(env).digest());
  const file = join(DATA_DIR, "secrets.key");
  if (!existsSync(file)) {
    writeFileSync(file, randomBytes(32).toString("hex"), { mode: 0o600 });
    try { chmodSync(file, 0o600); } catch { /* best effort */ }
  }
  return (cached = Buffer.from(readFileSync(file, "utf8").trim(), "hex"));
}

export function encrypt(plain: string, context: string): string {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key(), iv);
  c.setAAD(Buffer.from(context));
  const body = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return ["v1", iv.toString("base64url"), c.getAuthTag().toString("base64url"), body.toString("base64url")].join(".");
}
/** The context (the asset id) is bound in, so a value copied onto another asset will not decrypt. */
export function decrypt(sealed: string, context: string): string {
  const [v, iv, tag, body] = sealed.split(".");
  if (v !== "v1") throw new Error("Unknown secret format.");
  const d = createDecipheriv("aes-256-gcm", key(), Buffer.from(iv, "base64url"));
  d.setAAD(Buffer.from(context));
  d.setAuthTag(Buffer.from(tag, "base64url"));
  return Buffer.concat([d.update(Buffer.from(body, "base64url")), d.final()]).toString("utf8");
}

export function putSecret(assetId: string, orgId: string, kind: string, value: object): void {
  db.prepare("INSERT INTO asset_secrets (asset_id, org_id, kind, value, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(asset_id) DO UPDATE SET kind = excluded.kind, value = excluded.value, created_at = excluded.created_at")
    .run(assetId, orgId, kind, encrypt(JSON.stringify(value), assetId), new Date().toISOString());
}
export function getSecret<T>(assetId: string): T | null {
  const r = db.prepare("SELECT value FROM asset_secrets WHERE asset_id = ?").get(assetId) as { value: string } | undefined;
  return r ? (JSON.parse(decrypt(r.value, assetId)) as T) : null;
}
export function dropSecret(assetId: string): void {
  db.prepare("DELETE FROM asset_secrets WHERE asset_id = ?").run(assetId);
}
