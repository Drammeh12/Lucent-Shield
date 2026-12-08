// The application SDKs: a key per app (shown once, stored as a hash), the
// summaries the SDK sends, and the SDK files themselves.
import type { IncomingMessage, ServerResponse } from "node:http";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { db } from "../db.ts";
import { store } from "../store.ts";
import { json, readBody, limiter } from "../http.ts";
import { entitlement, monitorActive } from "../plans.ts";
import { isAdminUser } from "../access.ts";
import { signal } from "../detective.ts";
import { record } from "../ledger.ts";
import { audit, need, sees, type Ctx } from "./ctx.ts";

const FILES: Record<string, [string, string]> = {
  "/sdk/lucent-shield.mjs": [fileURLToPath(new URL("../../../sdk/node/lucent-shield.mjs", import.meta.url)), "text/javascript; charset=utf-8"],
  "/sdk/lucent-guard.mjs": [fileURLToPath(new URL("../../../sdk/node/lucent-guard.mjs", import.meta.url)), "text/javascript; charset=utf-8"],
  "/sdk/paste-guard.js": [fileURLToPath(new URL("../../ui/paste-guard.js", import.meta.url)), "text/javascript; charset=utf-8"],
  "/sdk/lucent_shield.py": [fileURLToPath(new URL("../../../sdk/python/lucent_shield.py", import.meta.url)), "text/x-python; charset=utf-8"],
  "/sdk/lucentshield.go": [fileURLToPath(new URL("../../../sdk/go/lucentshield.go", import.meta.url)), "text/plain; charset=utf-8"],
  "/sdk/LucentShield.java": [fileURLToPath(new URL("../../../sdk/java/LucentShield.java", import.meta.url)), "text/plain; charset=utf-8"],
};
const hash = (k: string) => createHash("sha256").update(k).digest("hex");
const perApp = limiter(12, 60_000);
const publicUrl = (req: IncomingMessage) => (process.env.LUCENT_PUBLIC_URL ?? "").trim().replace(/\/+$/, "") || `${process.env.TRUST_PROXY === "1" ? "https" : "http"}://${req.headers.host ?? "localhost"}`;

export async function sdkPublicRoutes(req: IncomingMessage, res: ServerResponse, path: string, method: string): Promise<boolean> {
  if (FILES[path] && method === "GET") {
    res.writeHead(200, { "Content-Type": FILES[path][1], "Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff" });
    res.end(readFileSync(FILES[path][0]));
    return true;
  }
  if (path !== "/api/v1/sdk/events" || method !== "POST") return false;
  const key = String(req.headers.authorization ?? "").replace(/^Bearer\s+/i, "").trim();
  const row = /^lsk_[A-Za-z0-9_-]{43}$/.test(key) ? (db.prepare("SELECT asset_id, org_id FROM app_keys WHERE key_hash = ?").get(hash(key)) as { asset_id: string; org_id: string } | undefined) : undefined;
  if (!row) { json(res, 401, { error: "Unknown app key. Make a new one in Lucent Shield." }); return true; }
  if (!perApp(row.asset_id)) { json(res, 429, { error: "Sending too often.", retryAfterSec: 60 }); return true; }
  const asset = store.get(row.asset_id), org = store.org(row.org_id);
  if (!asset || !org) { json(res, 401, { error: "This app was removed from Lucent Shield." }); return true; }
  if (!monitorActive(entitlement(org, !!asset.ownerId && isAdminUser(store.user(asset.ownerId))))) { json(res, 402, { error: "This organisation's trial or plan has ended, so events are not accepted." }); return true; }
  let body: any;
  try { body = await readBody(req, 256 * 1024); } catch { json(res, 413, { error: "Too large." }); return true; }
  const first = !(db.prepare("SELECT last_used_at FROM app_keys WHERE key_hash = ?").get(hash(key)) as any)?.last_used_at;
  db.prepare("UPDATE app_keys SET last_used_at = ? WHERE key_hash = ?").run(new Date().toISOString(), hash(key));
  const inc = signal({ orgId: org.id, asset, source: "sdk", type: "sdk.events", data: body });
  if (first) record({ action: "sdk.first-events", orgId: org.id, target: asset.target, detail: { asset: asset.id, sdk: String(body?.sdk ?? "").slice(0, 30) } });
  json(res, 200, { ok: true, incident: inc ? { id: inc.id, title: inc.diagnosis.title } : null });
  return true;
}

export async function sdkRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, org } = ctx;
  const m = path.match(/^\/api\/v1\/assets\/([0-9a-f-]{36})\/app-key$/);
  if (!m) return false;
  if (!need(ctx, "assets.write")) return true;
  const asset = store.get(m[1]);
  if (!asset || asset.orgId !== org.id || !sees(ctx, asset.id)) { json(res, 404, { error: "Not found." }); return true; }
  if (asset.kind !== "web" && asset.kind !== "repo") { json(res, 400, { error: "App keys are for applications: a website or a code repository." }); return true; }
  if (method === "GET") {
    const r = db.prepare("SELECT created_at, last_used_at FROM app_keys WHERE asset_id = ?").get(asset.id) as any;
    json(res, 200, { exists: !!r, createdAt: r?.created_at ?? null, lastUsedAt: r?.last_used_at ?? null });
    return true;
  }
  if (method === "POST") {
    await readBody(req);
    const key = `lsk_${randomBytes(32).toString("base64url")}`;
    db.prepare("DELETE FROM app_keys WHERE asset_id = ?").run(asset.id);
    db.prepare("INSERT INTO app_keys (key_hash, asset_id, org_id, created_at) VALUES (?, ?, ?, ?)").run(hash(key), asset.id, org.id, new Date().toISOString());
    audit(ctx, "sdk.key-created", asset.target, { asset: asset.id });
    const base = publicUrl(req);
    json(res, 200, { key, url: base, note: "Shown once. Any earlier key for this app stopped working.",
      guardNext: `curl -fsSL ${base}/sdk/lucent-guard.mjs -o lucent-guard.mjs\n\n// middleware.js (next to your app folder): blocks attacks before your pages and APIs see them\nimport { NextResponse } from "next/server";\nimport { LucentGuard } from "./lucent-guard.mjs";\nconst guard = new LucentGuard({ url: "${base}", key: process.env.LUCENT_APP_KEY });\nexport function middleware(request) { return guard.handle(request, () => NextResponse.next()); }\n\n// To switch an attacker's account off too, pass onLock: (request) => { /* find the user from their session and disable them */ }`,
      guardExpress: `curl -fsSL ${base}/sdk/lucent-guard.mjs -o lucent-guard.mjs\n\n// in your app, after the body parser and before your routes\nimport { LucentGuard } from "./lucent-guard.mjs";\nconst guard = new LucentGuard({ url: "${base}", key: process.env.LUCENT_APP_KEY,\n  onLock: async (req) => { if (req.user) await disableUser(req.user.id); }, // switch the attacker's account off\n});\napp.use(express.json());\napp.use(guard.express());`,
      paste: `<!-- in your page's <head>: refuses pasting attack code into any field, with a warning -->\n<script src="${base}/sdk/paste-guard.js"></script>\n\n<!-- or download it and serve it yourself (needed if your Content-Security-Policy only allows your own scripts) -->\ncurl -fsSL ${base}/sdk/paste-guard.js -o public/paste-guard.js`,
      node: `curl -fsSL ${base}/sdk/lucent-shield.mjs -o lucent-shield.mjs\n\n// in your app\nimport { LucentShield } from "./lucent-shield.mjs";\nconst shield = new LucentShield({ url: "${base}", key: process.env.LUCENT_APP_KEY });\napp.use(shield.express());            // counts 401, 403 and 5xx answers\nshield.loginFailed({ user, ip });      // in your sign-in route\nshield.loginSucceeded({ user, ip });`,
      python: `curl -fsSL ${base}/sdk/lucent_shield.py -o lucent_shield.py\n\n# in your app\nfrom lucent_shield import LucentShield\nshield = LucentShield(url="${base}", key=os.environ["LUCENT_APP_KEY"])\nshield.login_failed(user=user, ip=ip)   # in your sign-in view\nshield.access_denied(ip=ip, path=path)\nshield.error(exc, path=path)`,
      go: `mkdir -p lucentshield && curl -fsSL ${base}/sdk/lucentshield.go -o lucentshield/lucentshield.go\n\n// in your app (import "yourmodule/lucentshield")\nshield := lucentshield.New("${base}", os.Getenv("LUCENT_APP_KEY"))\ndefer shield.Close()\nhttp.ListenAndServe(":8080", shield.Middleware(mux)) // counts 401, 403 and 5xx answers\nshield.LoginFailed(user, ip)                          // in your sign-in handler\nshield.Error(err, r.URL.Path)`,
      java: `curl -fsSL ${base}/sdk/LucentShield.java -o src/main/java/LucentShield.java\n\n// in your app (add your package line to the file)\nLucentShield shield = new LucentShield("${base}", System.getenv("LUCENT_APP_KEY"));\nshield.loginFailed(user, ip);        // in your sign-in handler\nshield.response(status, ip, path);   // from a filter: counts 401, 403 and 5xx\nshield.error(exception, path);` });
    return true;
  }
  if (method === "DELETE") {
    db.prepare("DELETE FROM app_keys WHERE asset_id = ?").run(asset.id);
    audit(ctx, "sdk.key-deleted", asset.target, { asset: asset.id });
    json(res, 200, { ok: true });
    return true;
  }
  return false;
}
