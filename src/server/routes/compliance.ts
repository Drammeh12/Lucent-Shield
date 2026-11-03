// Compliance evidence: controls from ISO 27001, SOC 2, NIST CSF and Nigeria's NDPA,
// with what the platform's own records show for each, and statements by people.
import { json, readBody } from "../http.ts";
import { db } from "../db.ts";
import { verify } from "../ledger.ts";
import { can } from "../access.ts";
import { evaluate, snapshot, history, state, withdraw, ComplianceError, FRAMEWORKS, DISCLAIMER, type Framework, type ControlResult } from "../compliance.ts";
import { audit, need, orgWide, type Ctx } from "./ctx.ts";

const STATUS_TEXT: Record<string, string> = { met: "Evidence supports it", partly: "Partly supported", gap: "Gap", attestation_needed: "Needs a statement", not_applicable: "Not applicable" };

function frameworkOf(v: string | null): Framework | null {
  return v && v in FRAMEWORKS ? (v as Framework) : null;
}

function markdown(orgName: string, fw: Framework, e: ReturnType<typeof evaluate>, head: { seq: number; hash: string } | null, by: string): string {
  const f = FRAMEWORKS[fw];
  const line = (c: ControlResult) => [
    `### ${c.ref} ${c.title}`,
    ``,
    `**${STATUS_TEXT[c.status]}.** ${c.plain}`,
    ``,
    ...c.evidence.map((x) => `- ${x.title}: **${x.status.replace("_", " ")}**. ${x.detail}`),
    ...(c.attestationState ? [`- Statement by ${c.attestationState.by} on ${c.attestationState.at.slice(0, 10)}${c.attestationState.expired ? " (expired" : " (valid until"} ${c.attestationState.expiresAt.slice(0, 10)}): "${c.attestationState.statement}"`] : c.attestation ? [`- Statement needed: "${c.attestation.prompt}"`] : []),
    ...(c.notApplicable ? [`- Marked not applicable by ${c.notApplicable.by} on ${c.notApplicable.at.slice(0, 10)}: "${c.notApplicable.reason}"`] : []),
    ``,
  ].join("\n");
  return [
    `# ${f.name} (${f.version}): evidence for ${orgName}`,
    ``,
    `Generated ${e.generatedAt} by ${by} from Lucent Shield.`,
    ``,
    `> ${DISCLAIMER} ${f.note}`,
    ``,
    `| Evidence supports it | Partly | Gap | Needs a statement | Not applicable |`,
    `|---|---|---|---|---|`,
    `| ${e.summary.met} | ${e.summary.partly} | ${e.summary.gap} | ${e.summary.attestation_needed} | ${e.summary.not_applicable} |`,
    ``,
    ...e.controls.map(line),
    `---`,
    ``,
    `Trust Ledger head at export: entry ${head?.seq ?? "none"}, hash \`${head?.hash ?? "none"}\`. This export is itself recorded in the ledger (\`compliance.exported\`), so its date can be checked against the ledger.`,
    ``,
  ].join("\n");
}

export async function complianceRoutes(ctx: Ctx): Promise<boolean> {
  const { req, res, path, method, org, user, url, role } = ctx;
  if (!path.startsWith("/api/v1/compliance")) return false;
  if (!need(ctx, "view") || !orgWide(ctx)) return true;
  const decide = role === "owner" || role === "admin";

  if (path === "/api/v1/compliance" && method === "GET") {
    const fw = frameworkOf(url.searchParams.get("framework")) ?? "iso27001";
    // One summary a day is kept, so progress can be seen over time.
    const last = db.prepare("SELECT at FROM compliance_snapshots WHERE org_id = ? AND framework = ? ORDER BY at DESC LIMIT 1").get(org.id, fw) as { at: string } | undefined;
    if (!last || Date.now() - Date.parse(last.at) > 86_400_000) snapshot(org.id, fw);
    json(res, 200, { ...evaluate(org.id, fw), frameworks: FRAMEWORKS, disclaimer: DISCLAIMER, history: history(org.id, fw), canDecide: decide, canExport: can(role, "ledger.read"), statusText: STATUS_TEXT });
    return true;
  }

  if (path === "/api/v1/compliance/statements" && (method === "POST" || method === "DELETE")) {
    if (!decide) { json(res, 403, { error: "Only an owner or admin can make or withdraw statements for the organisation.", code: "forbidden" }); return true; }
    const body = await readBody(req);
    const kind = body.kind === "not_applicable" ? "not_applicable" : "attestation";
    const controlId = String(body.controlId ?? "");
    try {
      if (method === "POST") {
        state(org.id, controlId, kind, String(body.text ?? ""), { id: user.id, email: user.email });
        audit(ctx, kind === "attestation" ? "compliance.attested" : "compliance.not_applicable", controlId, { text: String(body.text ?? "").slice(0, 300) });
      } else {
        withdraw(org.id, controlId, kind);
        audit(ctx, "compliance.withdrawn", controlId, { kind });
      }
      json(res, 200, { ok: true });
    } catch (e) {
      if (e instanceof ComplianceError) { json(res, 400, { error: e.message }); return true; }
      throw e;
    }
    return true;
  }

  if (path === "/api/v1/compliance/export" && method === "GET") {
    if (!need(ctx, "ledger.read")) return true;
    const fw = frameworkOf(url.searchParams.get("framework"));
    if (!fw) { json(res, 400, { error: "Choose a framework: iso27001, soc2, nistcsf or ndpa." }); return true; }
    const format = url.searchParams.get("format") === "md" ? "md" : "json";
    const e = evaluate(org.id, fw);
    snapshot(org.id, fw);
    const head = verify().head;
    audit(ctx, "compliance.exported", fw, { format, summary: e.summary, ledgerHead: head?.hash ?? null });
    const day = new Date().toISOString().slice(0, 10);
    const name = `lucent-${fw}-evidence-${day}.${format}`;
    if (format === "md") {
      res.writeHead(200, { "Content-Type": "text/markdown; charset=utf-8", "Content-Disposition": `attachment; filename="${name}"`, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
      res.end(markdown(org.name, fw, e, head, user.email));
      return true;
    }
    json(res, 200, { organisation: org.name, frameworkInfo: FRAMEWORKS[fw], disclaimer: DISCLAIMER, exportedBy: user.email, ledgerHead: head, ...e }, { "Content-Disposition": `attachment; filename="${name}"` });
    return true;
  }
  return false;
}
