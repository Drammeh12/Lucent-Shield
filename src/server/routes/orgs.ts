// Organisations: creating them, switching between them, members, roles and invitations.
import { store, ROLES, type Role } from "../store.ts";
import { assignable } from "../access.ts";
import { json, readBody } from "../http.ts";
import { entitlement, memberBlocked } from "../plans.ts";
import { audit, need, type Ctx } from "./ctx.ts";
import * as D from "../departments.ts";

const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[a-z]{2,24}$/i;
const isRole = (r: unknown): r is Role => ROLES.includes(r as Role);

export async function orgRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, user, org, role, admin } = ctx;

  if (path === "/api/orgs" && method === "GET") {
    json(res, 200, { orgs: store.orgsFor(user.id).map((m) => ({ id: m.org.id, name: m.org.name, kind: m.org.kind, role: m.role })), current: org.id });
    return true;
  }

  if (path === "/api/orgs" && method === "POST") {
    const body = await readBody(req);
    const name = String(body.name ?? "").trim().slice(0, 80);
    if (name.length < 2) { json(res, 400, { error: "Give the organisation a name." }); return true; }
    if (store.orgsFor(user.id).filter((m) => m.role === "owner").length >= 20) { json(res, 400, { error: "You own 20 organisations already." }); return true; }
    const made = store.createOrg({ name, kind: "team", userId: user.id });
    // A trial that is running carries over (same end date): it is not a new trial.
    const personal = store.personalOrg(user.id);
    if (personal?.trial && Date.parse(personal.trial.endsAt) > Date.now()) store.updateOrg(made.id, (o) => { o.trial = personal.trial; o.bashCloud = personal.bashCloud; });
    ctx.session.orgId = made.id;
    audit(ctx, "org.created", name, { kind: "team" }, made.id);
    json(res, 200, { ok: true, org: { id: made.id, name: made.name, kind: made.kind } });
    return true;
  }

  if (path === "/api/orgs/switch" && method === "POST") {
    const body = await readBody(req);
    const id = String(body.orgId ?? "");
    if (!store.role(id, user.id)) { json(res, 404, { error: "Not found." }); return true; }
    ctx.session.orgId = id;
    json(res, 200, { ok: true });
    return true;
  }

  if (path === "/api/orgs/current" && method === "PATCH") {
    if (!need(ctx, "org.manage")) return true;
    const body = await readBody(req);
    const name = String(body.name ?? "").trim().slice(0, 80);
    if (name.length < 2) { json(res, 400, { error: "Give the organisation a name." }); return true; }
    store.updateOrg(org.id, (o) => { o.name = name; });
    audit(ctx, "org.renamed", name, { from: org.name });
    json(res, 200, { ok: true });
    return true;
  }

  if (path === "/api/orgs/current" && method === "DELETE") {
    if (!need(ctx, "org.delete")) return true;
    if (org.kind === "personal") { json(res, 400, { error: "Your personal workspace goes when you delete your account." }); return true; }
    const body = await readBody(req);
    if (String(body.confirm ?? "") !== org.name) { json(res, 400, { error: `Type the organisation's name (${org.name}) to confirm.` }); return true; }
    audit(ctx, "org.deleted", org.name, { assets: store.list(org.id).length });
    store.deleteOrg(org.id);
    ctx.session.orgId = undefined;
    json(res, 200, { ok: true });
    return true;
  }

  if (path === "/api/orgs/current/members" && method === "GET") {
    const canManage = role === "owner" || role === "admin";
    const depName = new Map(D.all(org.id).map((d) => [d.id, d.name]));
    const members = store.members(org.id).map((m) => ({ ...m, scoped: D.isScoped(org.id, m.userId), departments: D.placesOf(org.id, m.userId).map((p) => ({ id: p.departmentId, name: depName.get(p.departmentId) ?? "", lead: p.lead })) }));
    json(res, 200, { members, invites: canManage ? store.invites(org.id).map((i) => ({ ...i, departmentName: i.departmentId ? depName.get(i.departmentId) ?? null : null })) : [], assignable: assignable(role), kind: org.kind, you: user.id });
    return true;
  }

  if (path === "/api/orgs/current/invites" && method === "POST") {
    if (!need(ctx, "members.manage")) return true;
    if (org.kind === "personal") { json(res, 400, { error: "Your personal workspace is just for you. Create an organisation to work with a team." }); return true; }
    const body = await readBody(req);
    const email = String(body.email ?? "").trim().toLowerCase();
    const r = body.role;
    if (!EMAIL_RE.test(email)) { json(res, 400, { error: "Enter a valid email address." }); return true; }
    if (!isRole(r) || !assignable(role).includes(r)) { json(res, 400, { error: "You cannot give that role." }); return true; }
    if (store.members(org.id).some((x) => x.email === email)) { json(res, 400, { error: "That person is already a member." }); return true; }
    const over = memberBlocked(entitlement(org, admin), store.members(org.id).length + store.invites(org.id).filter((i) => i.email !== email).length);
    if (over) { json(res, 402, { error: over, code: "plan_limit" }); return true; }
    const inv = store.createInvite(org.id, email, r, user.id);
    audit(ctx, "member.invited", email, { role: r });
    json(res, 200, { ok: true, invite: inv, note: "They see the invitation the next time they log in to Lucent Shield with this email." });
    return true;
  }

  const inv = path.match(/^\/api\/orgs\/current\/invites\/([0-9a-f-]{36})$/);
  if (inv && method === "DELETE") {
    if (!need(ctx, "members.manage")) return true;
    const i = store.invite(inv[1]);
    if (!i || i.orgId !== org.id) { json(res, 404, { error: "Not found." }); return true; }
    store.deleteInvite(i.id);
    audit(ctx, "member.invite-cancelled", i.email);
    json(res, 200, { ok: true });
    return true;
  }

  const answer = path.match(/^\/api\/invites\/([0-9a-f-]{36})\/(accept|decline)$/);
  if (answer && method === "POST") {
    const i = store.invite(answer[1]);
    if (!i || i.email !== user.email) { json(res, 404, { error: "Not found." }); return true; }
    const target = store.org(i.orgId)!;
    store.deleteInvite(i.id);
    if (answer[2] === "accept") {
      store.addMember(i.orgId, user.id, i.role);
      // Invited into a department: they join it and see only it.
      const dep = i.departmentId ? D.get(i.orgId, i.departmentId) : undefined;
      if (dep) { D.addMember(i.orgId, dep.id, user.id, false); D.setScoped(i.orgId, user.id, true); }
      ctx.session.orgId = i.orgId;
      audit({ ...ctx, role: i.role }, "member.joined", user.email, { role: i.role, department: dep?.name ?? null }, i.orgId);
    } else audit(ctx, "member.invite-declined", user.email, {}, i.orgId);
    json(res, 200, { ok: true, org: { id: target.id, name: target.name } });
    return true;
  }

  const mem = path.match(/^\/api\/orgs\/current\/members\/([0-9a-f-]{36})$/);
  if (mem) {
    const targetId = mem[1];
    const targetRole = store.role(org.id, targetId);
    if (!targetRole) { json(res, 404, { error: "Not found." }); return true; }
    const owners = store.members(org.id).filter((x) => x.role === "owner").length;
    const email = store.user(targetId)?.email ?? targetId;

    if (method === "PATCH") {
      if (!need(ctx, "members.manage")) return true;
      // Separation of duties: nobody changes their own role.
      if (targetId === user.id) { json(res, 400, { error: "Ask another owner or admin to change your role." }); return true; }
      const body = await readBody(req);
      // Limiting someone to their departments, or lifting the limit.
      if (body.scoped !== undefined && body.role === undefined) {
        try { D.setScoped(org.id, targetId, !!body.scoped); } catch (e) { json(res, 400, { error: (e as Error).message }); return true; }
        audit(ctx, body.scoped ? "member.limited-to-departments" : "member.limit-lifted", email, { departments: D.placesOf(org.id, targetId).length });
        json(res, 200, { ok: true });
        return true;
      }
      const r = body.role;
      if (!isRole(r) || !assignable(role).includes(r)) { json(res, 400, { error: "You cannot give that role." }); return true; }
      if (targetRole === "owner" && role !== "owner") { json(res, 403, { error: "Only an owner can change another owner." }); return true; }
      if (targetRole === "owner" && r !== "owner" && owners <= 1) { json(res, 400, { error: "An organisation needs at least one owner." }); return true; }
      store.setRole(org.id, targetId, r);
      audit(ctx, "member.role-changed", email, { from: targetRole, to: r });
      json(res, 200, { ok: true });
      return true;
    }
    if (method === "DELETE") {
      const leaving = targetId === user.id;
      if (!leaving && !need(ctx, "members.manage")) return true;
      if (targetRole === "owner" && !leaving && role !== "owner") { json(res, 403, { error: "Only an owner can remove an owner." }); return true; }
      if (targetRole === "owner" && owners <= 1) { json(res, 400, { error: "An organisation needs at least one owner. Make someone else an owner first." }); return true; }
      if (org.kind === "personal" && targetId === org.createdBy) { json(res, 400, { error: "You cannot leave your personal workspace." }); return true; }
      store.removeMember(org.id, targetId);
      audit(ctx, leaving ? "member.left" : "member.removed", email, { role: targetRole });
      if (leaving) ctx.session.orgId = undefined;
      json(res, 200, { ok: true });
      return true;
    }
  }
  return false;
}
