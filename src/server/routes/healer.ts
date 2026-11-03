// Self-Healer: proposing, approving and undoing repairs; the automation policy and emergency switches.
import { store } from "../store.ts";
import { json, readBody } from "../http.ts";
import { ACTIONS, propose, approve, reject, undo, get, list, policyOf, setPolicy, globalOff, setGlobal, HealerError, type Action } from "../healer.ts";
import { PUBLIC_KEY } from "../signing.ts";
import { audit, need, sees, assetScope, type Ctx } from "./ctx.ts";

export async function healerRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, org, user, role, url, admin } = ctx;

  if (path === "/api/admin/automation" && method === "POST") {
    if (!admin) { json(res, 403, { error: "Admins only." }); return true; }
    const body = await readBody(req);
    setGlobal(body.enabled !== false);
    audit(ctx, body.enabled === false ? "automation.global-off" : "automation.global-on", "installation", {}, null);
    json(res, 200, { ok: true, globalOff: globalOff() });
    return true;
  }
  if (!path.startsWith("/api/v1/remediations") && !path.startsWith("/api/v1/automation")) return false;

  if (path === "/api/v1/automation" && method === "GET") {
    json(res, 200, { policy: policyOf(org), globalOff: globalOff(), actions: ACTIONS, canChange: role === "owner" || role === "admin" });
    return true;
  }
  if (path === "/api/v1/automation" && method === "PATCH") {
    if (role !== "owner" && role !== "admin") { json(res, 403, { error: "Only an owner or admin can change the automation policy.", code: "forbidden" }); return true; }
    const body = await readBody(req);
    const before = policyOf(org);
    const after = setPolicy(org.id, body);
    audit(ctx, after.enabled !== before.enabled ? (after.enabled ? "automation.org-on" : "automation.org-off") : "automation.policy-changed", org.name, { before, after });
    json(res, 200, { policy: after });
    return true;
  }

  try {
    if (path === "/api/v1/remediations" && method === "GET") { json(res, 200, { remediations: list(org.id, { status: url.searchParams.get("status") ?? "all", incidentId: url.searchParams.get("incident") ?? undefined, assetIds: assetScope(ctx) }) }); return true; }
    if (path === "/api/v1/remediations" && method === "POST") {
      if (!need(ctx, "assets.write")) return true;
      const body = await readBody(req);
      const asset = store.get(String(body.assetId ?? ""));
      if (!asset || asset.orgId !== org.id || !sees(ctx, asset.id)) { json(res, 404, { error: "Not found." }); return true; }
      if (!((body.action as string) in ACTIONS)) { json(res, 400, { error: "Unknown action." }); return true; }
      const reason = String(body.reason ?? "").trim();
      if (reason.length < 5) { json(res, 400, { error: "Say why this repair is needed." }); return true; }
      const r = propose({ org: store.org(org.id)!, asset, action: body.action as Action, params: body.params ?? {}, reason, by: user, incidentId: body.incidentId ? String(body.incidentId) : null, recoveryPlan: body.recoveryPlan });
      json(res, 200, { remediation: r });
      return true;
    }
    const m = path.match(/^\/api\/v1\/remediations\/([0-9a-f-]{36})(?:\/(approve|reject|cancel|undo))?$/);
    if (!m) return false;
    const seen = get(org.id, m[1]);
    if (!seen || !sees(ctx, seen.assetId)) { json(res, 404, { error: "Not found." }); return true; }
    if (!m[2] && method === "GET") {
      const r = get(org.id, m[1]);
      if (!r) { json(res, 404, { error: "Not found." }); return true; }
      json(res, 200, { remediation: r });
      return true;
    }
    if (m[2] && method === "POST") {
      if (!get(org.id, m[1])) { json(res, 404, { error: "Not found." }); return true; }
      if (!need(ctx, "assets.write")) return true;
      const body = await readBody(req);
      const r = m[2] === "approve" ? approve(org.id, m[1], user, role, body.recoveryPlan)
        : m[2] === "undo" ? undo(org.id, m[1], user)
        : reject(org.id, m[1], user, body.reason, m[2] === "cancel");
      json(res, 200, { remediation: get(org.id, r.id) });
      return true;
    }
  } catch (err) {
    if (err instanceof HealerError) { json(res, err.message === "Not found." ? 404 : 400, { error: err.message }); return true; }
    throw err;
  }
  return false;
}

/** Lucent Shield's public signing key, for Bash Cloud to check repair requests. */
export const signingKeyBody = () => ({ alg: "Ed25519", key: PUBLIC_KEY, use: "Repair requests from Lucent Shield to Bash Cloud." });
