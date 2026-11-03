// Incidents found by Detective, and how people handle them.
import { json, readBody } from "../http.ts";
import { list, get, update, metrics, IncidentError, CLASS_TEXT, type Classification, type IncidentStatus } from "../detective.ts";
import { audit, need, sees, assetScope, type Ctx } from "./ctx.ts";

export async function incidentRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, org, user, url, role } = ctx;
  if (!path.startsWith("/api/v1/incidents")) return false;
  if (path === "/api/v1/incidents" && method === "GET") {
    json(res, 200, list(org.id, { status: url.searchParams.get("status") ?? "active", limit: Number(url.searchParams.get("limit")) || 50, offset: Number(url.searchParams.get("offset")) || 0, assetIds: assetScope(ctx) }));
    return true;
  }
  if (path === "/api/v1/incidents/metrics" && method === "GET") { json(res, 200, { ...metrics(org.id, Date.now(), assetScope(ctx)), classes: CLASS_TEXT }); return true; }
  const m = path.match(/^\/api\/v1\/incidents\/([0-9a-f-]{36})$/);
  if (!m) return false;
  const seen = get(org.id, m[1]);
  if (!seen || !sees(ctx, seen.assetId)) { json(res, 404, { error: "Not found." }); return true; }
  if (method === "GET") {
    const inc = get(org.id, m[1]);
    if (!inc) { json(res, 404, { error: "Not found." }); return true; }
    json(res, 200, { incident: inc });
    return true;
  }
  if (method === "PATCH") {
    if (!need(ctx, "assets.write")) return true;
    const body = await readBody(req);
    const cls = body.classification as Classification | undefined;
    // Calling something a confirmed security incident is a decision for owners and admins.
    if (cls === "confirmed_incident" && role !== "owner" && role !== "admin") { json(res, 403, { error: "Only an owner or admin can confirm a security incident.", code: "forbidden" }); return true; }
    try {
      const before = get(org.id, m[1]);
      if (!before) { json(res, 404, { error: "Not found." }); return true; }
      const inc = update(org.id, m[1], { status: body.status as IncidentStatus | undefined, classification: cls, note: body.note }, user.email);
      if (inc.classification !== before.classification) audit(ctx, inc.classification === "confirmed_incident" ? "incident.confirmed" : "incident.classified", inc.diagnosis.title, { incident: inc.id, from: before.classification, to: inc.classification, note: body.note });
      if (inc.status !== before.status) audit(ctx, `incident.${inc.status}`, inc.diagnosis.title, { incident: inc.id, note: body.note });
      json(res, 200, { incident: get(org.id, m[1]) });
    } catch (err) {
      if (err instanceof IncidentError) { json(res, err.message === "Not found." ? 404 : 400, { error: err.message }); return true; }
      throw err;
    }
    return true;
  }
  return false;
}
