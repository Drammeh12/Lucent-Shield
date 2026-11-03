// Findings: the organisation's list of problems, each with a status, an owner and a history.
import { store } from "../store.ts";
import { scopeFor } from "../departments.ts";
import { json, readBody } from "../http.ts";
import { list, get, setStatus, assign, comment, metrics, FindingError, type FindingStatus, type TrackedFinding } from "../findings.ts";
import { audit, need, sees, assetScope, type Ctx } from "./ctx.ts";

export async function findingRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, org, user, url, role } = ctx;
  if (!path.startsWith("/api/v1/findings")) return false;
  const me = { id: user.id, email: user.email };

  if (path === "/api/v1/findings" && method === "GET") {
    const q = url.searchParams;
    json(res, 200, list(org.id, { status: q.get("status") ?? "active", severity: q.get("severity") ?? undefined, assetId: q.get("asset") ?? undefined, assigneeId: q.get("assignee") === "me" ? user.id : q.get("assignee") ?? undefined, q: q.get("q") ?? undefined, limit: Number(q.get("limit")) || 50, offset: Number(q.get("offset")) || 0, assetIds: assetScope(ctx) }));
    return true;
  }
  if (path === "/api/v1/findings/metrics" && method === "GET") { json(res, 200, metrics(org.id, Date.now(), assetScope(ctx))); return true; }

  const m = path.match(/^\/api\/v1\/findings\/([0-9a-f-]{36})(\/comments)?$/);
  if (!m) return false;
  const id = m[1];
  const seen = get(org.id, id);
  if (!seen || !sees(ctx, seen.assetId)) { json(res, 404, { error: "Not found." }); return true; }
  try {
    if (!m[2] && method === "GET") {
      const f = get(org.id, id);
      if (!f) { json(res, 404, { error: "Not found." }); return true; }
      json(res, 200, { finding: f });
      return true;
    }
    if (!m[2] && method === "PATCH") {
      if (!need(ctx, "assets.write")) return true;
      const body = await readBody(req);
      let f: TrackedFinding | undefined = get(org.id, id);
      if (!f) { json(res, 404, { error: "Not found." }); return true; }
      if (body.status !== undefined) {
        const status = String(body.status) as FindingStatus;
        // Accepting a risk is a decision for the people who answer for the organisation.
        if (status === "accepted" && role !== "owner" && role !== "admin") { json(res, 403, { error: "Only an owner or admin can accept a risk.", code: "forbidden" }); return true; }
        const from = f.status;
        const changed = setStatus(org.id, id, status, me, body.reason);
        f = changed;
        if (changed.status !== from) audit(ctx, status === "accepted" ? "finding.risk-accepted" : "finding.status-changed", changed.title, { finding: id, asset: changed.assetId, from, to: status, reason: status === "accepted" ? changed.acceptedReason : undefined });
      }
      if (body.assigneeId !== undefined) {
        const to = body.assigneeId ? String(body.assigneeId) : null;
        if (to && !store.role(org.id, to)) { json(res, 400, { error: "That person is not a member of this organisation." }); return true; }
        const theirs = to ? scopeFor(org.id, to, store.role(org.id, to)!) : null;
        if (theirs && !theirs.assets.has(seen.assetId)) { json(res, 400, { error: "That person is limited to departments that do not include this asset." }); return true; }
        const who = to ? store.user(to)! : null;
        const moved = assign(org.id, id, who ? { id: who.id, email: who.email } : null, me);
        audit(ctx, "finding.assigned", moved.title, { finding: id, to: who?.email ?? null });
      }
      json(res, 200, { finding: get(org.id, id) });
      return true;
    }
    if (m[2] && method === "POST") {
      // Everyone but viewers can discuss a finding.
      if (role === "viewer") { json(res, 403, { error: "Your role does not allow comments.", code: "forbidden" }); return true; }
      const body = await readBody(req);
      comment(org.id, id, String(body.text ?? ""), me);
      json(res, 200, { finding: get(org.id, id) });
      return true;
    }
  } catch (err) {
    if (err instanceof FindingError) { json(res, err.message === "Not found." ? 404 : 400, { error: err.message }); return true; }
    throw err;
  }
  return false;
}
