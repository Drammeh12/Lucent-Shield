/**
 * Departments and delegated administration.
 *
 * An organisation can be divided into departments (business units, teams,
 * subsidiaries), nested up to four levels. Assets belong to at most one
 * department. Members can be placed in departments, and a member can be
 * "limited to their departments": then they see only the assets of their
 * departments and the departments below them, and the findings, incidents and
 * repairs of those assets. Owners and admins always see the whole organisation.
 *
 * A department lead (a member with the security role or above) runs their part
 * of the organisation without being an admin: they add and remove people in
 * their departments, invite new people into them (as viewer or security, limited
 * to the department), create sub-departments, name leads below them, and move
 * assets between departments they lead. They cannot change anyone's role in the
 * organisation, lift a limit, or see outside their departments.
 */
import { randomUUID } from "node:crypto";
import { db, tx } from "./db.ts";
import { store, type Role } from "./store.ts";

export interface Department { id: string; orgId: string; parentId: string | null; name: string; createdAt: string }
/** What a limited member may see. null means the whole organisation. */
export interface Scope { departments: Set<string>; assets: Set<string> }

export const MAX_DEPTH = 4;
export const MAX_DEPARTMENTS = 200;
export class DepartmentError extends Error {}

const row = (r: any): Department => ({ id: r.id, orgId: r.org_id, parentId: r.parent_id, name: r.name, createdAt: r.created_at });

export function all(orgId: string): Department[] {
  return (db.prepare("SELECT * FROM departments WHERE org_id = ? ORDER BY name COLLATE NOCASE").all(orgId) as any[]).map(row);
}
export function get(orgId: string, id: string): Department | undefined {
  const r = db.prepare("SELECT * FROM departments WHERE id = ? AND org_id = ?").get(id, orgId);
  return r ? row(r) : undefined;
}

/** The departments given, and every department below them. */
export function withDescendants(orgId: string, ids: Iterable<string>): Set<string> {
  const list = all(orgId);
  const out = new Set<string>();
  const stack = [...ids].filter((id) => list.some((d) => d.id === id));
  while (stack.length) {
    const id = stack.pop()!;
    if (out.has(id)) continue;
    out.add(id);
    for (const d of list) if (d.parentId === id) stack.push(d.id);
  }
  return out;
}
function depthOf(orgId: string, id: string | null): number {
  let n = 0;
  for (let cur = id; cur; n++) cur = get(orgId, cur)?.parentId ?? null;
  return n;
}

/* ---------------- structure ---------------- */

function cleanName(name: unknown): string {
  const n = String(name ?? "").trim().replace(/\s+/g, " ").slice(0, 60);
  if (n.length < 2) throw new DepartmentError("Give the department a name (at least 2 characters).");
  return n;
}
function siblingClash(orgId: string, parentId: string | null, name: string, except?: string): boolean {
  return all(orgId).some((d) => d.parentId === parentId && d.id !== except && d.name.toLowerCase() === name.toLowerCase());
}

export function create(orgId: string, name: unknown, parentId: string | null): Department {
  const n = cleanName(name);
  if (parentId && !get(orgId, parentId)) throw new DepartmentError("The parent department was not found.");
  if (depthOf(orgId, parentId) >= MAX_DEPTH) throw new DepartmentError(`Departments go at most ${MAX_DEPTH} levels deep.`);
  if (all(orgId).length >= MAX_DEPARTMENTS) throw new DepartmentError(`An organisation can have at most ${MAX_DEPARTMENTS} departments.`);
  if (siblingClash(orgId, parentId, n)) throw new DepartmentError("A department with that name already exists there.");
  const d: Department = { id: randomUUID(), orgId, parentId, name: n, createdAt: new Date().toISOString() };
  db.prepare("INSERT INTO departments (id, org_id, parent_id, name, created_at) VALUES (?, ?, ?, ?, ?)").run(d.id, orgId, parentId, n, d.createdAt);
  return d;
}
export function rename(orgId: string, id: string, name: unknown): Department {
  const d = get(orgId, id);
  if (!d) throw new DepartmentError("Not found.");
  const n = cleanName(name);
  if (siblingClash(orgId, d.parentId, n, id)) throw new DepartmentError("A department with that name already exists there.");
  db.prepare("UPDATE departments SET name = ? WHERE id = ?").run(n, id);
  return { ...d, name: n };
}
/** Removes an empty-of-children department. Its assets and pending invitations move up to its parent (or out of any department). */
export function remove(orgId: string, id: string): { movedAssets: number } {
  const d = get(orgId, id);
  if (!d) throw new DepartmentError("Not found.");
  if (all(orgId).some((x) => x.parentId === id)) throw new DepartmentError("Delete or move the departments inside it first.");
  return tx(() => {
    const assets = store.list(orgId).filter((a) => a.departmentId === id);
    for (const a of assets) store.updateAsset(a.id, (x) => { x.departmentId = d.parentId; });
    db.prepare("UPDATE invites SET department_id = ? WHERE department_id = ?").run(d.parentId, id);
    db.prepare("DELETE FROM departments WHERE id = ?").run(id);
    return { movedAssets: assets.length };
  });
}

/* ---------------- people ---------------- */

export function members(orgId: string, id: string): { userId: string; email: string; name: string; lead: boolean; role: Role; scoped: boolean }[] {
  return (db.prepare("SELECT dm.user_id, dm.lead, m.role, m.scoped, u.doc FROM department_members dm JOIN memberships m ON m.org_id = dm.org_id AND m.user_id = dm.user_id JOIN users u ON u.id = dm.user_id WHERE dm.department_id = ? AND dm.org_id = ? ORDER BY dm.lead DESC, dm.added_at").all(id, orgId) as any[])
    .map((r) => { const u = JSON.parse(r.doc); return { userId: r.user_id, email: u.email, name: u.name, lead: !!r.lead, role: r.role, scoped: !!r.scoped }; });
}
export function placesOf(orgId: string, userId: string): { departmentId: string; lead: boolean }[] {
  return (db.prepare("SELECT department_id, lead FROM department_members WHERE org_id = ? AND user_id = ?").all(orgId, userId) as any[]).map((r) => ({ departmentId: r.department_id, lead: !!r.lead }));
}
const LEAD_ROLES: Role[] = ["owner", "admin", "security"];

export function addMember(orgId: string, id: string, userId: string, lead: boolean): void {
  if (!get(orgId, id)) throw new DepartmentError("Not found.");
  const role = store.role(orgId, userId);
  if (!role) throw new DepartmentError("Only members of the organisation can join its departments. Invite them first.");
  if (lead && !LEAD_ROLES.includes(role)) throw new DepartmentError("A lead needs the security role or above in the organisation, because leads add assets and run assessments.");
  db.prepare("INSERT INTO department_members (department_id, org_id, user_id, lead, added_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(department_id, user_id) DO UPDATE SET lead = excluded.lead")
    .run(id, orgId, userId, lead ? 1 : 0, new Date().toISOString());
}
export function removeMember(orgId: string, id: string, userId: string): boolean {
  return Number(db.prepare("DELETE FROM department_members WHERE department_id = ? AND org_id = ? AND user_id = ?").run(id, orgId, userId).changes) > 0;
}

export function isScoped(orgId: string, userId: string): boolean {
  return !!(db.prepare("SELECT scoped FROM memberships WHERE org_id = ? AND user_id = ?").get(orgId, userId) as { scoped: number } | undefined)?.scoped;
}
export function setScoped(orgId: string, userId: string, scoped: boolean): void {
  const role = store.role(orgId, userId);
  if (!role) throw new DepartmentError("Not found.");
  if (scoped && (role === "owner" || role === "admin")) throw new DepartmentError("Owners and admins always see the whole organisation. Give a lower role first.");
  db.prepare("UPDATE memberships SET scoped = ? WHERE org_id = ? AND user_id = ?").run(scoped ? 1 : 0, orgId, userId);
}

/** What this member may see: null for the whole organisation. */
export function scopeFor(orgId: string, userId: string, role: Role): Scope | null {
  if (role === "owner" || role === "admin" || !isScoped(orgId, userId)) return null;
  const departments = withDescendants(orgId, placesOf(orgId, userId).map((p) => p.departmentId));
  const assets = new Set(store.list(orgId).filter((a) => a.departmentId && departments.has(a.departmentId)).map((a) => a.id));
  return { departments, assets };
}
/** Departments this member leads, with everything below them. */
export function ledBy(orgId: string, userId: string): Set<string> {
  return withDescendants(orgId, placesOf(orgId, userId).filter((p) => p.lead).map((p) => p.departmentId));
}
/** Departments strictly below the ones this member leads (where they may name leads and rename). */
export function ledBelow(orgId: string, userId: string): Set<string> {
  const direct = placesOf(orgId, userId).filter((p) => p.lead).map((p) => p.departmentId);
  const out = new Set<string>();
  for (const d of direct) for (const x of withDescendants(orgId, [d])) if (x !== d) out.add(x);
  return out;
}

/* ---------------- assets ---------------- */

export function assign(orgId: string, assetId: string, departmentId: string | null): void {
  const a = store.get(assetId);
  if (!a || a.orgId !== orgId) throw new DepartmentError("Not found.");
  if (departmentId && !get(orgId, departmentId)) throw new DepartmentError("Department not found.");
  store.updateAsset(assetId, (x) => { x.departmentId = departmentId; });
}

/* ---------------- the overview ---------------- */

/** Each department with its people and, including the departments below it, its assets, open findings and active incidents. */
export function overview(orgId: string, visible: Set<string> | null) {
  const list = all(orgId);
  const assets = store.list(orgId).filter((a) => a.kind !== "artifact");
  const f = db.prepare("SELECT asset_id, severity, COUNT(*) AS n FROM findings WHERE org_id = ? AND status IN ('open','in_progress') GROUP BY asset_id, severity").all(orgId) as { asset_id: string; severity: string; n: number }[];
  const inc = db.prepare("SELECT asset_id, COUNT(*) AS n FROM incidents WHERE org_id = ? AND status != 'resolved' GROUP BY asset_id").all(orgId) as { asset_id: string; n: number }[];
  return list.filter((d) => !visible || visible.has(d.id)).map((d) => {
    const under = withDescendants(orgId, [d.id]);
    const ids = new Set(assets.filter((a) => a.departmentId && under.has(a.departmentId)).map((a) => a.id));
    const sev = (s: string) => f.filter((r) => ids.has(r.asset_id) && r.severity === s).reduce((n, r) => n + r.n, 0);
    return {
      ...d,
      depth: depthOf(orgId, d.id) - 1,
      members: members(orgId, d.id),
      directAssets: assets.filter((a) => a.departmentId === d.id).map((a) => ({ id: a.id, name: a.name, kind: a.kind, shield: a.shield })),
      assets: ids.size,
      openFindings: { critical: sev("critical"), high: sev("high"), medium: sev("medium"), low: sev("low") },
      activeIncidents: inc.filter((r) => ids.has(r.asset_id)).reduce((n, r) => n + r.n, 0),
    };
  });
}

/** What the page needs to know about this person's departments. */
export function departmentAccess(orgId: string, userId: string, role: Role) {
  const scope = scopeFor(orgId, userId, role);
  const names = new Map(all(orgId).map((d) => [d.id, d.name]));
  const places = placesOf(orgId, userId);
  return {
    limited: !!scope,
    member: places.map((p) => ({ id: p.departmentId, name: names.get(p.departmentId) ?? "", lead: p.lead })),
    leads: places.some((p) => p.lead),
    /** Departments this person may put new assets in (their own when limited; any when not). */
    forAssets: (scope ? [...scope.departments] : [...names.keys()]).map((id) => ({ id, name: names.get(id) ?? "" })).sort((a, b) => a.name.localeCompare(b.name)),
  };
}
