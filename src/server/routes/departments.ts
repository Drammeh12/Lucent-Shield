// Departments: structure, people, leads, invitations into a department, and moving assets.
import { store, type Role } from "../store.ts";
import { json, readBody } from "../http.ts";
import { entitlement, memberBlocked } from "../plans.ts";
import * as D from "../departments.ts";
import { audit, sees, type Ctx } from "./ctx.ts";

const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[a-z]{2,24}$/i;
const RANK: Record<Role, number> = { viewer: 0, auditor: 1, security: 2, admin: 3, owner: 4 };

export async function departmentRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, org, user, role, admin } = ctx;
  if (!path.startsWith("/api/v1/departments")) return false;
  const boss = role === "owner" || role === "admin";
  const led = D.ledBy(org.id, user.id);
  const below = D.ledBelow(org.id, user.id);
  const name = (id: string | null) => (id ? D.get(org.id, id)?.name ?? id : "no department");
  const deny = (msg: string) => json(res, 403, { error: msg, code: "forbidden" });

  try {
    if (path === "/api/v1/departments" && method === "GET") {
      const visible = ctx.scope ? new Set([...ctx.scope.departments, ...led]) : null;
      const places = D.placesOf(org.id, user.id);
      json(res, 200, {
        departments: D.overview(org.id, visible),
        you: { scoped: !!ctx.scope, member: places.map((p) => p.departmentId), lead: [...led], leadBelow: [...below] },
        canManage: boss,
        unassigned: boss || !ctx.scope ? store.list(org.id).filter((a) => !a.departmentId && a.kind !== "artifact").map((a) => ({ id: a.id, name: a.name, kind: a.kind })) : [],
        members: boss || led.size ? store.members(org.id).map((m) => ({ userId: m.userId, name: m.name, email: m.email, role: m.role, scoped: D.isScoped(org.id, m.userId) })) : [],
        limits: { depth: D.MAX_DEPTH, departments: D.MAX_DEPARTMENTS },
      });
      return true;
    }

    if (path === "/api/v1/departments" && method === "POST") {
      const body = await readBody(req);
      const parentId = body.parentId ? String(body.parentId) : null;
      // Owners and admins create anywhere; a lead creates inside a department they lead.
      if (!boss && !(parentId && led.has(parentId))) { deny(parentId ? "You can create departments only inside ones you lead." : "Only an owner or admin creates top-level departments."); return true; }
      if (org.kind === "personal") { json(res, 400, { error: "Your personal workspace is just for you. Create an organisation to use departments." }); return true; }
      const d = D.create(org.id, body.name, parentId);
      audit(ctx, "department.created", d.name, { department: d.id, parent: parentId ? name(parentId) : null });
      json(res, 200, { department: d });
      return true;
    }

    if (path === "/api/v1/departments/assign" && method === "POST") {
      const body = await readBody(req);
      const assetId = String(body.assetId ?? "");
      const to = body.departmentId ? String(body.departmentId) : null;
      const a = store.get(assetId);
      if (!a || a.orgId !== org.id || !sees(ctx, assetId)) { json(res, 404, { error: "Not found." }); return true; }
      // A lead moves assets only between departments they lead.
      if (!boss && !(to && led.has(to) && a.departmentId && led.has(a.departmentId))) { deny("You can move assets only between departments you lead."); return true; }
      const from = a.departmentId ?? null;
      D.assign(org.id, assetId, to);
      audit(ctx, "asset.department-changed", a.target, { asset: a.name, from: name(from), to: name(to) });
      json(res, 200, { ok: true });
      return true;
    }

    const m = path.match(/^\/api\/v1\/departments\/([0-9a-f-]{36})(?:\/(members|invites)(?:\/([0-9a-f-]{36}))?)?$/);
    if (!m) return false;
    const id = m[1];
    const dep = D.get(org.id, id);
    if (!dep || (ctx.scope && !ctx.scope.departments.has(id) && !led.has(id))) { json(res, 404, { error: "Not found." }); return true; }

    if (!m[2] && method === "PATCH") {
      if (!boss && !below.has(id)) { deny("Only an owner, an admin or the lead of the department above can rename it."); return true; }
      const body = await readBody(req);
      const d = D.rename(org.id, id, body.name);
      audit(ctx, "department.renamed", d.name, { department: id, from: dep.name });
      json(res, 200, { department: d });
      return true;
    }
    if (!m[2] && method === "DELETE") {
      if (!boss) { deny("Only an owner or admin deletes departments."); return true; }
      const r = D.remove(org.id, id);
      audit(ctx, "department.deleted", dep.name, { department: id, assetsMovedTo: name(dep.parentId), assets: r.movedAssets });
      json(res, 200, { ok: true, ...r });
      return true;
    }

    if (m[2] === "members" && !m[3] && method === "POST") {
      const body = await readBody(req);
      const userId = String(body.userId ?? "");
      const lead = !!body.lead;
      if (!boss && !led.has(id)) { deny("You can add people only to departments you lead."); return true; }
      // Leads name leads only below their own department, so nobody promotes themselves sideways.
      if (lead && !boss && !below.has(id)) { deny("Only an owner, an admin or the lead of the department above can name a lead here."); return true; }
      const was = D.members(org.id, id).find((x) => x.userId === userId);
      if (was?.lead && !lead && !boss && !below.has(id)) { deny("Only an owner, an admin or the lead of the department above can change a lead."); return true; }
      D.addMember(org.id, id, userId, lead);
      audit(ctx, lead ? "department.lead-named" : "department.member-added", store.user(userId)?.email ?? userId, { department: dep.name });
      json(res, 200, { ok: true });
      return true;
    }
    if (m[2] === "members" && m[3] && method === "DELETE") {
      const userId = m[3];
      const target = D.members(org.id, id).find((x) => x.userId === userId);
      if (!target) { json(res, 404, { error: "Not found." }); return true; }
      const allowed = boss || (led.has(id) && (!target.lead || below.has(id))) || userId === user.id;
      if (!allowed) { deny("Only an owner, an admin or the lead of the department above can remove a lead."); return true; }
      D.removeMember(org.id, id, userId);
      audit(ctx, "department.member-removed", target.email, { department: dep.name, wasLead: target.lead });
      json(res, 200, { ok: true, note: target.scoped ? "They are limited to their departments, so they no longer see this one." : undefined });
      return true;
    }

    // Invitations into a department: the new member is limited to it.
    if (m[2] === "invites" && !m[3] && method === "POST") {
      if (!boss && !led.has(id)) { deny("You can invite people only into departments you lead."); return true; }
      const body = await readBody(req);
      const email = String(body.email ?? "").trim().toLowerCase();
      const r = String(body.role ?? "viewer") as Role;
      if (!EMAIL_RE.test(email)) { json(res, 400, { error: "Enter a valid email address." }); return true; }
      if (!["viewer", "auditor", "security"].includes(r) || RANK[r] > RANK[role]) { json(res, 400, { error: "People invited into a department can be viewer, auditor or security, and never above your own role." }); return true; }
      if (store.members(org.id).some((x) => x.email === email)) { json(res, 400, { error: "That person is already a member. Add them to the department instead." }); return true; }
      const over = memberBlocked(entitlement(org, admin), store.members(org.id).length + store.invites(org.id).filter((i) => i.email !== email).length);
      if (over) { json(res, 402, { error: over, code: "plan_limit" }); return true; }
      const inv = store.createInvite(org.id, email, r, user.id, id);
      audit(ctx, "member.invited", email, { role: r, department: dep.name, limitedToDepartment: true });
      json(res, 200, { ok: true, invite: inv, note: `They will see only ${dep.name} and the departments inside it.` });
      return true;
    }
  } catch (e) {
    if (e instanceof D.DepartmentError) { json(res, e.message === "Not found." ? 404 : 400, { error: e.message }); return true; }
    throw e;
  }
  return false;
}
