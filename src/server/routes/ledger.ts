// The Trust Ledger, as an organisation's members see it.
import { json } from "../http.ts";
import { list, verify, exportLedger, checkpoint, ledgerCount } from "../ledger.ts";
import { audit, need, orgWide, type Ctx } from "./ctx.ts";

export async function ledgerRoutes(ctx: Ctx): Promise<boolean> {
  const { res, path, method, org, url, admin } = ctx;
  if (!path.startsWith("/api/v1/ledger")) return false;
  if (!need(ctx, "ledger.read") || !orgWide(ctx)) return true;
  // The platform admin can look at the whole installation's ledger.
  const all = admin && url.searchParams.get("scope") === "all";
  const orgId = all ? undefined : org.id;

  if (path === "/api/v1/ledger" && method === "GET") {
    const limit = Math.min(Math.max(1, Number(url.searchParams.get("limit")) || 50), 500);
    const before = Number(url.searchParams.get("before")) || undefined;
    const action = url.searchParams.get("action") ?? undefined;
    const entries = list({ orgId, limit, before, action });
    json(res, 200, { entries, total: ledgerCount(orgId), next: entries.length === limit ? entries[entries.length - 1].seq : null });
    return true;
  }
  // Recomputes every hash and checkpoint signature. Covers the whole chain:
  // one changed entry anywhere shows here, whichever organisation it belongs to.
  if (path === "/api/v1/ledger/verify" && method === "POST") {
    const r = verify();
    audit(ctx, "ledger.verified", null, { ok: r.ok, entries: r.entries, problem: r.problem });
    json(res, 200, r);
    return true;
  }
  if (path === "/api/v1/ledger/checkpoint" && method === "POST") {
    if (!admin) { json(res, 403, { error: "Only the platform admin signs checkpoints by hand. They are also signed automatically." }); return true; }
    json(res, 200, { checkpoint: checkpoint() });
    return true;
  }
  if (path === "/api/v1/ledger/export" && method === "GET") {
    audit(ctx, "ledger.exported", null, { scope: all ? "all" : "organisation" });
    const day = new Date().toISOString().slice(0, 10);
    json(res, 200, exportLedger(orgId), { "Content-Disposition": `attachment; filename="lucent-ledger-${all ? "all" : "org"}-${day}.json"` });
    return true;
  }
  return false;
}
