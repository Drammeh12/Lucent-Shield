"use strict";
// Organisation, Trust Ledger and Integrations pages, and the Bash Cloud
// sign-on and "protect your application" flow. Loaded before app.js, which
// passes in its helpers. Every number shown here comes from the server.
window.LucentWorkspace = function (h) {
  const { api, esc, ic, timeAgo, confirmBox, root } = h;
  const ROLE_TEXT = {
    owner: "Everything, including billing and deleting the organisation",
    admin: "Manage members, assets and settings",
    security: "Add, verify, scan and monitor assets; read the ledger",
    auditor: "Read everything, including the ledger; change nothing",
    viewer: "See assets and reports",
  };
  const cap = (s) => String(s || "").charAt(0).toUpperCase() + String(s || "").slice(1);

  /* ---------------- organisation ---------------- */
  async function orgView(el, ctx) {
    el.innerHTML = `<div class="empty">Loading…</div>`;
    let d;
    try { d = await api("/api/orgs/current/members"); } catch (ex) { el.innerHTML = `<div class="empty">${esc(ex.message)}</div>`; return; }
    const manage = d.assignable.length > 0;
    const soleOwner = ctx.role === "owner" && d.members.filter((m) => m.role === "owner").length === 1;
    const personal = d.kind === "personal";
    el.innerHTML = `
      <div class="pg-head"><div><h2>${esc(ctx.org.name)}</h2><p class="muted">${personal ? "Your personal workspace. Only you can see it." : `${d.members.length} ${d.members.length === 1 ? "member" : "members"}. Your role: <b>${esc(cap(ctx.role))}</b>.`}</p></div>
        <div class="pg-act">${ctx.perms.includes("org.manage") ? `<button class="ghost small" id="orgRename" type="button">Rename</button>` : ""}<button class="btn small" id="orgNew" type="button">New organisation</button></div></div>
      ${personal ? `<div class="pnl note-pnl">${ic("key", 16)}<div><b>Working with a team?</b> Create an organisation, invite people and give each a role. The server checks the role on every action, and every change is recorded in the Trust Ledger.</div></div>` : ""}
      ${ctx.perms.includes("members.manage") ? `<div class="pnl co-guide">${ic("shield", 18)}<div><b>Setting Lucent Shield up for a company?</b><p>Follow the company playbook: the roles to give, how to connect websites, code, clouds, servers and apps, and the daily and weekly routine your team follows.</p>
        <div class="arow2"><button class="btn small" id="coVideo" type="button">Watch the company video</button><a class="ghost small" href="/companies" target="_blank" rel="noopener">Read the step-by-step guide</a></div></div></div>` : ""}
      <div class="pnl adm-block"><div class="ph"><h3>${ic("key", 16)} Members</h3></div>
        <div class="adm-table"><table><thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Access</th><th>Two-step</th><th>Since</th><th></th></tr></thead><tbody>
        ${d.members.map((m) => `<tr data-uid="${esc(m.userId)}"><td><b>${esc(m.name)}</b>${m.userId === d.you ? ` <span class="tag secure">You</span>` : ""}</td><td>${esc(m.email)}</td>
          <td>${manage && m.userId !== d.you && (m.role !== "owner" || ctx.role === "owner") ? `<select data-role>${d.assignable.map((r) => `<option value="${r}" ${r === m.role ? "selected" : ""}>${cap(r)}</option>`).join("")}</select>` : esc(cap(m.role))}</td>
          <td>${accessCell(m, manage && m.userId !== d.you && m.role !== "owner" && m.role !== "admin")}</td>
          <td>${m.twoStep ? "On" : "Not yet"}</td><td>${new Date(m.since).toLocaleDateString()}</td>
          <td>${(manage && m.userId !== d.you && (m.role !== "owner" || ctx.role === "owner")) || (m.userId === d.you && !personal && !soleOwner) ? `<button class="ghost small" data-remove type="button">${m.userId === d.you ? "Leave" : "Remove"}</button>` : ""}</td></tr>`).join("")}
        </tbody></table></div></div>
      ${manage && !personal ? `<div class="pnl adm-block"><div class="ph"><h3>${ic("globe", 16)} Invite someone</h3></div>
        <form id="invForm" class="invform"><input name="email" type="email" placeholder="name@company.com" required aria-label="Email">
          <select name="role" aria-label="Role">${d.assignable.map((r) => `<option value="${r}" ${r === "viewer" ? "selected" : ""}>${cap(r)}</option>`).join("")}</select>
          <button class="btn small" type="submit">Invite</button></form>
        <div class="err" id="invErr" role="alert"></div>
        <p class="adm-note">They see the invitation the next time they log in with that email. ${Object.entries(ROLE_TEXT).filter(([r]) => d.assignable.includes(r)).map(([r, t]) => `<b>${cap(r)}</b>: ${esc(t)}.`).join(" ")}</p>
        ${d.invites.length ? `<div class="adm-table"><table><thead><tr><th>Waiting for</th><th>Role</th><th>Sent</th><th></th></tr></thead><tbody>${d.invites.map((i) => `<tr data-inv="${esc(i.id)}"><td>${esc(i.email)}${i.departmentName ? `<div class="sub">into ${esc(i.departmentName)} only</div>` : ""}</td><td>${esc(cap(i.role))}</td><td>${timeAgo(i.createdAt)}</td><td><button class="ghost small" data-cancel type="button">Cancel</button></td></tr>`).join("")}</tbody></table></div>` : ""}
      </div>` : ""}
      ${ctx.perms.includes("org.delete") && !personal ? `<div class="set danger"><div class="ts-head"><div><h3>Delete this organisation</h3><p>Deletes its assets, results, alerts and memberships. The Trust Ledger keeps its record of what happened.</p></div></div><button class="btn danger-btn" id="orgDel" type="button">Delete organisation</button></div>` : ""}`;

    const cv = el.querySelector("#coVideo");
    if (cv) cv.onclick = () => window.LucentTour && window.LucentTour.open({ company: true });
    const reload = () => orgView(el, ctx);
    el.querySelector("#orgNew").onclick = async () => {
      const ok = await confirmBox({ title: "New organisation", body: `<label class="lf">Name<input id="newOrgName" maxlength="80" placeholder="Kola Bank Security"></label>`, go: "Create" });
      if (!ok) return;
      try { await api("/api/orgs", { method: "POST", body: { name: h.lastInput() } }); h.reloadAll("org"); } catch (ex) { alert(ex.message); }
    };
    const rn = el.querySelector("#orgRename");
    if (rn) rn.onclick = async () => {
      const ok = await confirmBox({ title: "Rename", body: `<label class="lf">New name<input maxlength="80" value="${esc(ctx.org.name)}"></label>`, go: "Save" });
      if (!ok) return;
      try { await api("/api/orgs/current", { method: "PATCH", body: { name: h.lastInput() } }); h.reloadAll("org"); } catch (ex) { alert(ex.message); }
    };
    el.querySelectorAll("[data-role]").forEach((s) => { s.onchange = async () => {
      const uid = s.closest("tr").dataset.uid;
      try { await api(`/api/orgs/current/members/${uid}`, { method: "PATCH", body: { role: s.value } }); } catch (ex) { alert(ex.message); }
      reload();
    }; });
    el.querySelectorAll("[data-scope]").forEach((b) => { b.onclick = async () => {
      const uid = b.closest("tr").dataset.uid, on = b.dataset.scope === "on";
      if (on && !confirm("Limit this person to their departments? They will see only the assets of the departments they belong to.")) return;
      try { await api(`/api/orgs/current/members/${uid}`, { method: "PATCH", body: { scoped: on } }); } catch (ex) { alert(ex.message); }
      reload();
    }; });
    el.querySelectorAll("[data-remove]").forEach((b) => { b.onclick = async () => {
      const uid = b.closest("tr").dataset.uid;
      const self = uid === d.you;
      const ok = await confirmBox({ title: self ? "Leave the organisation" : "Remove member", body: `<p>${self ? "You will lose access to its assets and reports." : "They will lose access straight away."}</p>`, go: self ? "Leave" : "Remove" });
      if (!ok) return;
      try { await api(`/api/orgs/current/members/${uid}`, { method: "DELETE" }); } catch (ex) { return alert(ex.message); }
      self ? h.reloadAll("overview") : reload();
    }; });
    el.querySelectorAll("[data-cancel]").forEach((b) => { b.onclick = async () => { await api(`/api/orgs/current/invites/${b.closest("tr").dataset.inv}`, { method: "DELETE" }).catch(() => {}); reload(); }; });
    const f = el.querySelector("#invForm");
    if (f) f.onsubmit = async (e) => {
      e.preventDefault();
      const err = el.querySelector("#invErr"); err.textContent = "";
      try { await api("/api/orgs/current/invites", { method: "POST", body: { email: f.email.value.trim(), role: f.role.value } }); reload(); }
      catch (ex) { err.textContent = ex.message; if (ex.code === "plan_limit") h.openPlans(); }
    };
    const del = el.querySelector("#orgDel");
    if (del) del.onclick = async () => {
      const ok = await confirmBox({ title: "Delete organisation", body: `<p>Type <b>${esc(ctx.org.name)}</b> to confirm.</p><label class="lf">Name<input autocomplete="off"></label>`, go: "Delete for good" });
      if (!ok) return;
      try { await api("/api/orgs/current", { method: "DELETE", body: { confirm: h.lastInput() } }); h.reloadAll("overview"); } catch (ex) { alert(ex.message); }
    };
  }

  /** Whole organisation, or limited to departments; owners and admins can switch it. */
  function accessCell(m, canSwitch) {
    const deps = m.departments.map((x) => `${esc(x.name)}${x.lead ? " (lead)" : ""}`).join(", ");
    const text = m.scoped ? `<b>Only ${deps || "no department yet"}</b>` : `Whole organisation${deps ? `<div class="sub">${deps}</div>` : ""}`;
    return text + (canSwitch ? `<div><button class="linkbtn" data-scope="${m.scoped ? "off" : "on"}" type="button">${m.scoped ? "Give whole access" : "Limit to departments"}</button></div>` : "");
  }

  /** Invitations waiting for the signed-in person. */
  function invitesBanner(invites) {
    if (!invites?.length) return "";
    return invites.map((i) => `<div class="pnl invite-banner" data-inv="${esc(i.id)}">${ic("key", 18)}<div class="ib-t">You are invited to <b>${esc(i.orgName)}</b> as <b>${esc(cap(i.role))}</b>.</div>
      <button class="ghost small" data-ans="decline" type="button">Decline</button><button class="btn small" data-ans="accept" type="button">Join</button></div>`).join("");
  }
  function wireInvites(scope) {
    scope.querySelectorAll(".invite-banner [data-ans]").forEach((b) => { b.onclick = async () => {
      const id = b.closest(".invite-banner").dataset.inv;
      try { await api(`/api/invites/${id}/${b.dataset.ans}`, { method: "POST" }); } catch (ex) { return alert(ex.message); }
      h.reloadAll(b.dataset.ans === "accept" ? "overview" : null);
    }; });
  }

  /* ---------------- Trust Ledger ---------------- */
  const ACTION_TEXT = {
    "account.created": "Account created", "account.deleted": "Account deleted", "auth.login": "Signed in", "auth.lockout": "Sign-ins locked after repeated failures",
    "mfa.enabled": "Two-step login turned on", "mfa.reset": "Two-step login moved to a new phone",
    "asset.added": "Asset added", "asset.removed": "Asset removed", "ownership.verified": "Ownership proven", "ownership.review-requested": "Ownership review requested",
    "ownership.approved": "Ownership approved by the Lucent Shield team", "ownership.declined": "Ownership declined",
    "authorization.granted": "Permission to assess recorded", "assessment.completed": "Assessment completed", "report.exported": "Report downloaded",
    "monitoring.enabled": "Monitoring turned on", "monitoring.paused": "Monitoring paused",
    "org.created": "Organisation created", "org.renamed": "Organisation renamed", "org.deleted": "Organisation deleted",
    "member.invited": "Member invited", "member.joined": "Member joined", "member.removed": "Member removed", "member.left": "Member left", "member.role-changed": "Role changed", "member.invite-cancelled": "Invitation cancelled", "member.invite-declined": "Invitation declined",
    "plan.changed": "Plan changed", "ledger.verified": "Ledger checked", "ledger.exported": "Ledger exported", "ledger.started": "Ledger started", "data.imported": "Data moved into the database",
    "department.created": "Department created", "department.renamed": "Department renamed", "department.deleted": "Department deleted", "department.member-added": "Added to a department", "department.member-removed": "Removed from a department", "department.lead-named": "Department lead named", "asset.department-changed": "Asset moved to a department", "member.limited-to-departments": "Member limited to departments", "member.limit-lifted": "Member given whole access",
    "cloud.connected": "Cloud account connected", "cloud.key-replaced": "Cloud access key replaced", "cloud.regions-changed": "Cloud regions changed", "cloud.moved-to-role": "Cloud account moved to a role", "agent.created": "Server added", "agent.token-replaced": "Agent token replaced", "agent.first-report": "First report from an agent", "agent.silent": "Agent stopped reporting", "agent.reporting-again": "Agent reporting again",
    "compliance.exported": "Compliance evidence exported", "compliance.attested": "Compliance statement made", "compliance.not_applicable": "Control marked not applicable", "compliance.withdrawn": "Compliance statement withdrawn",
    "remediation.proposed": "Repair proposed", "remediation.approved": "Repair approved", "remediation.succeeded": "Repair done", "remediation.failed": "Repair failed", "remediation.rejected": "Repair rejected", "remediation.cancelled": "Repair cancelled", "remediation.blocked": "Repair blocked",
    "automation.org-off": "Repairs stopped (emergency switch)", "automation.org-on": "Repairs allowed again", "automation.policy-changed": "Repair policy changed", "automation.global-off": "All repairs stopped by the platform admin", "automation.global-on": "Repairs allowed again by the platform admin",
    "incident.opened": "Incident opened", "incident.confirmed": "Security incident confirmed", "incident.classified": "Incident reclassified", "incident.resolved": "Incident resolved", "incident.investigating": "Incident investigation started", "incident.open": "Incident reopened",
    "finding.status-changed": "Finding status changed", "finding.risk-accepted": "Risk accepted", "finding.assigned": "Finding assigned",
    "app.registered": "Application connected", "identity.linked": "Bash Cloud account linked", "integration.deploy-event": "Bash Cloud deployment received",
    "sso.rejected": "Bash Cloud sign-on refused", "sso.replayed": "Reused Bash Cloud sign-on refused", "integration.event-rejected": "Bash Cloud event refused",
  };
  async function ledgerView(el, ctx, before) {
    if (!ctx.perms.includes("ledger.read")) { el.innerHTML = `<div class="empty">Your role (${esc(cap(ctx.role))}) does not include the Trust Ledger. Ask an owner or admin.</div>`; return; }
    if (!before) el.innerHTML = `<div class="empty">Loading…</div>`;
    const scope = h.isAdmin() && el.dataset.scope === "all" ? "&scope=all" : "";
    let d;
    try { d = await api(`/api/v1/ledger?limit=50${before ? `&before=${before}` : ""}${scope}`); } catch (ex) { el.innerHTML = `<div class="empty">${esc(ex.message)}</div>`; return; }
    const rows = d.entries.map((e) => `<tr><td class="mono">#${e.seq}</td><td>${new Date(e.at).toLocaleString()}</td><td><b>${esc(ACTION_TEXT[e.action] || e.action)}</b><div class="sub mono">${esc(e.action)}</div></td>
      <td>${esc(e.actorEmail || "System")}</td><td class="wrapcell">${esc(e.target || "")}</td><td class="mono" title="${esc(e.hash)}">${esc(e.hash.slice(0, 12))}…</td></tr>`).join("");
    if (before) {
      el.querySelector("tbody").insertAdjacentHTML("beforeend", rows);
      const more = el.querySelector("#ledMore");
      if (d.next) more.dataset.next = d.next; else more.remove();
      return;
    }
    el.innerHTML = `
      <div class="pg-head"><div><h2>Trust Ledger</h2><p class="muted">Every important action in ${scope ? "this installation" : esc(ctx.org.name)}: who did it, when and from where. ${d.total} ${d.total === 1 ? "entry" : "entries"}.</p></div>
        <div class="pg-act">${h.isAdmin() ? `<button class="ghost small" id="ledScope" type="button">${scope ? "This organisation only" : "Whole installation"}</button>` : ""}<a class="ghost small" href="/api/v1/ledger/export${scope ? "?scope=all" : ""}" download>Export</a><button class="btn small" id="ledVerify" type="button">${ic("shield", 14)} Check integrity</button></div></div>
      <div id="ledResult"></div>
      <div class="pnl note-pnl">${ic("key", 16)}<div>Entries cannot be edited or deleted: the database refuses it. Each entry's fingerprint (hash) includes the one before it, so changing any old entry breaks every fingerprint after it, and the server signs the chain regularly. <b>Check integrity</b> recomputes all of it. To guard against someone who controls the server itself, export the ledger regularly and keep the copy elsewhere.</div></div>
      <div class="pnl adm-block"><div class="adm-table"><table><thead><tr><th>#</th><th>When</th><th>What</th><th>Who</th><th>On</th><th>Fingerprint</th></tr></thead><tbody>${rows || `<tr><td colspan="6">Nothing recorded yet.</td></tr>`}</tbody></table></div>
      ${d.next ? `<button class="ghost small" id="ledMore" data-next="${d.next}" type="button">Show older</button>` : ""}</div>`;
    const sc = el.querySelector("#ledScope");
    if (sc) sc.onclick = () => { el.dataset.scope = scope ? "" : "all"; ledgerView(el, ctx); };
    const more = el.querySelector("#ledMore");
    if (more) more.onclick = () => ledgerView(el, ctx, more.dataset.next);
    el.querySelector("#ledVerify").onclick = async (ev) => {
      const b = ev.currentTarget; b.disabled = true;
      const out = el.querySelector("#ledResult");
      try {
        const r = await api("/api/v1/ledger/verify", { method: "POST" });
        out.innerHTML = r.ok
          ? `<div class="pnl verdict ok">${ic("shield", 18)}<div><b>Intact.</b> The whole chain checks out: ${r.entries} entries (other organisations' entries are included in the check but stay private) and ${r.checkpoints} signed ${r.checkpoints === 1 ? "checkpoint" : "checkpoints"}. Checked ${new Date(r.verifiedAt).toLocaleTimeString()}.</div></div>`
          : `<div class="pnl verdict bad">${ic("alert", 18)}<div><b>Problem found at entry ${r.brokenAt}.</b> ${esc(r.problem)} Keep your exported copies and contact the platform administrator.</div></div>`;
      } catch (ex) { out.innerHTML = `<div class="err">${esc(ex.message)}</div>`; }
      b.disabled = false;
    };
  }

  /* ---------------- integrations ---------------- */
  const STATE = { connected: ["secure", "Connected"], available: ["secure", "Available"], error: ["exposed", "Not working"], "not-configured": ["at_risk", "Not set up"], planned: ["new", "Planned"] };
  async function integrationsView(el, ctx) {
    el.innerHTML = `<div class="empty">Loading…</div>`;
    let d;
    try { d = await api("/api/v1/integrations"); } catch (ex) { el.innerHTML = `<div class="empty">${esc(ex.message)}</div>`; return; }
    if (ctx?.perms?.includes("assets.write")) { try { [d.awsSetup, d.fed] = await Promise.all([api("/api/v1/cloud/aws/setup"), api("/api/v1/cloud/federation")]); } catch { d.awsSetup = d.awsSetup || null; } }
    const tag = (s) => `<span class="tag ${STATE[s][0]}">${STATE[s][1]}</span>`;
    const b = d.bashcloud;
    el.innerHTML = `
      <div class="pg-head"><div><h2>Integrations</h2><p class="muted">What Lucent Shield is connected to. Nothing is shown as connected unless it really is.</p></div></div>
      <div class="pnl adm-block intg"><div class="ph"><h3>${ic("server", 16)} Bash Cloud</h3>${tag(b.state)}</div>
        <p>${esc(b.detail || "")}</p>
        <div class="kvs"><div><span>Your Bash Cloud account</span><b>${b.linked ? "Linked" : "Not linked"}</b></div><div><span>Apps connected</span><b>${b.apps}</b></div><div><span>Last deployment received</span><b>${b.lastEventAt ? timeAgo(b.lastEventAt) : "None yet"}</b></div></div>
        <p class="adm-note">${b.linked ? "Every app you deploy on Bash Cloud is connected and assessed automatically." : "To link it, open your app in Bash Cloud and press <b>Activate my free protection</b>. Bash Cloud customers get 30 days free."}</p>
        ${b.admin ? `<details class="adv"><summary>Administrator details</summary><div class="kvs"><div><span>Bash Cloud address</span><b>${esc(b.admin.url || "LUCENT_BASHCLOUD_URL not set")}</b></div><div><span>Signing key</span><b>${esc(b.admin.keySource)}</b></div><div><span>Last sign-on</span><b>${b.admin.lastSsoAt ? timeAgo(b.admin.lastSsoAt) : "None since start"}</b></div></div>
          ${b.admin.lastError ? `<p class="err">${esc(b.admin.lastError)}</p>` : ""}
          ${b.admin.recentEvents.length ? `<div class="adm-table"><table><thead><tr><th>Received</th><th>Type</th><th>Status</th></tr></thead><tbody>${b.admin.recentEvents.map((e) => `<tr><td>${timeAgo(e.receivedAt)}</td><td>${esc(e.type)}</td><td>${esc(e.status)}</td></tr>`).join("")}</tbody></table></div>` : ""}</details>` : ""}
      </div>
      ${cloudPanel({ ...d, clouds: d.clouds.filter((c) => c.provider === "aws") }, ctx)}
      ${otherCloudPanel(d, ctx, "azure")}
      ${otherCloudPanel(d, ctx, "gcp")}
      ${serversPanel(d, ctx)}
      <div class="intg-grid">${d.others.map((o) => `<div class="pnl intg"><div class="ph"><h3>${esc(o.name)}</h3>${tag(o.state)}</div><p>${esc(o.how)}</p></div>`).join("")}</div>`;
    wireCloud(el, ctx, () => integrationsView(el, ctx));
  }

  const SHIELD_TAG = { secure: ["secure", "No serious problems"], at_risk: ["at_risk", "Needs attention"], exposed: ["exposed", "Serious problems"], new: ["new", "Not assessed yet"] };
  const shieldTag = (s) => `<span class="tag ${(SHIELD_TAG[s] || SHIELD_TAG.new)[0]}">${(SHIELD_TAG[s] || SHIELD_TAG.new)[1]}</span>`;
  const deptSelect = (ctx) => ctx?.depts?.forAssets?.length ? `<select name="departmentId" aria-label="Department">${ctx.depts.limited ? "" : `<option value="">No department</option>`}${ctx.depts.forAssets.map((x) => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join("")}</select>` : "";

  function cloudPanel(d, ctx) {
    const write = ctx.perms.includes("assets.write");
    return `<div class="pnl adm-block intg"><div class="ph"><h3>${ic("globe", 16)} Amazon Web Services</h3>${d.clouds.length ? `<span class="tag secure">${d.clouds.length} connected</span>` : `<span class="tag secure">Available</span>`}</div>
      <p>Lucent Shield reviews an AWS account's security settings through a read-only role (or a read-only key): the root user, people without MFA, old keys, network rules open to the internet, public storage buckets, audit logging and disk encryption. It only reads; it never changes anything.</p>
      ${d.clouds.length ? `<div class="adm-table"><table><thead><tr><th>Account</th><th>Access</th><th>Regions</th><th>Last assessed</th><th>State</th><th></th></tr></thead><tbody>${d.clouds.map((c) => `<tr data-cid="${esc(c.id)}"><td><b>${esc(c.name)}</b><div class="sub mono">${esc(c.accountId || "")}</div></td><td>${c.method === "role" ? `<span class="tag secure">Role, no key stored</span>` : `<span class="mono">${esc(c.keyHint || "")}</span>`}</td><td>${c.regions.length ? esc(c.regions.join(", ")) : "All enabled"}</td><td>${c.lastScanAt ? timeAgo(c.lastScanAt) : "Not yet"}</td><td>${shieldTag(c.shield)}</td>
        <td>${write ? `<button class="linkbtn" data-cscan type="button">Assess now</button>${c.method === "role" ? "" : `${d.awsSetup?.available ? `<button class="linkbtn" data-crole type="button">Switch to a role</button>` : ""}<button class="linkbtn" data-ckey type="button">Replace key</button>`}` : ""}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${write && d.awsSetup?.available ? `<details class="adv" ${d.clouds.length ? "" : "open"}><summary>Connect ${d.clouds.length ? "another" : "an"} AWS account with a role (recommended, no key)</summary>
        <p class="faint small">You create a read-only role in your account that only Lucent Shield can use, and only with your organisation's own code. Nothing secret is given to Lucent Shield.</p>
        <ol class="steps-small">
          <li>Open CloudFormation in your AWS console, choose Create stack, With new resources, Upload a template file, and upload <button class="linkbtn" id="awsTpl" type="button">this template</button>. It creates the role <b>LucentShieldAudit</b> with only the SecurityAudit policy.</li>
          <li>Or create it by hand: IAM, Roles, Create role, AWS account, Another AWS account: <b class="mono">${esc(d.awsSetup.lucentAccount)}</b>. Tick Require external ID and enter <b class="mono">${esc(d.awsSetup.externalId)}</b>. Attach <b>SecurityAudit</b> and name it LucentShieldAudit.</li>
          <li>Copy the role's ARN (from the stack's Outputs, or the role's page) and paste it below.</li>
        </ol>
        <form id="awsRoleForm" class="cform">
          <input name="name" maxlength="100" placeholder="Name, e.g. Production" aria-label="Name">
          <input name="roleArn" required maxlength="600" placeholder="arn:aws:iam::123456789012:role/LucentShieldAudit" aria-label="Role ARN" spellcheck="false">
          <input name="regions" maxlength="400" placeholder="Regions (optional, e.g. eu-west-2, us-east-1)" aria-label="Regions">
          ${deptSelect(ctx)}
          <label class="agree"><input type="checkbox" name="authorized"><span>This AWS account is ours (or I am allowed to review it), and I permit Lucent Shield to read its security settings through this role, now and on a schedule if monitored. This permission is recorded.</span></label>
          <button class="btn small" type="submit">Connect and assess</button><div class="err" id="awsRoleErr" role="alert"></div>
        </form>
      </details>` : ""}
      ${write ? `<details class="adv" ${d.clouds.length || d.awsSetup?.available ? "" : "open"}><summary>Connect ${d.clouds.length ? "another" : "an"} AWS account with a read-only key</summary>
        <ol class="steps-small">
          <li>In the AWS console, open IAM, Users, and create a user named <b>lucent-shield-audit</b> without console access.</li>
          <li>Attach only the AWS managed policy <b>SecurityAudit</b>. It can read settings and nothing else.</li>
          <li>Open the user, Security credentials, Create access key, and choose "Application running outside AWS". Copy both parts.</li>
        </ol>
        <form id="awsForm" class="cform">
          <input name="name" maxlength="100" placeholder="Name, e.g. Production" aria-label="Name">
          <input name="accessKeyId" required maxlength="128" placeholder="Access key ID (AKIA…)" aria-label="Access key ID" autocomplete="off" spellcheck="false">
          <input name="secretAccessKey" required type="password" maxlength="128" placeholder="Secret access key" aria-label="Secret access key" autocomplete="new-password">
          <input name="regions" maxlength="400" placeholder="Regions (optional, e.g. eu-west-2, us-east-1)" aria-label="Regions">
          ${deptSelect(ctx)}
          <label class="agree"><input type="checkbox" name="authorized"><span>This AWS account is ours (or I am allowed to review it), and I permit Lucent Shield to read its security settings with this key, now and on a schedule if monitored. This permission is recorded.</span></label>
          <button class="btn small" type="submit">Connect and assess</button><div class="err" id="awsErr" role="alert"></div>
        </form>
        <p class="adm-note">The key is encrypted before it is stored, never shown again, and used only for read-only calls. Root user keys are refused. Delete the account's card to remove the key.</p>
      </details>` : ""}
    </div>`;
  }

  const CLOUD = {
    azure: { name: "Microsoft Azure", unit: "subscription", intro: "Lucent Shield reviews a subscription's security settings with a read-only app registration: network security groups open to the internet, storage that can be made public, SQL servers open to every address, key vault protection, how many Owners there are, Defender and the activity log. It only reads.",
      steps: ["In Microsoft Entra ID, App registrations, create a registration named lucent-shield-audit. Copy its Application (client) ID and Directory (tenant) ID.", "Under Certificates and secrets, add a client secret and copy its Value.", "In the subscription, Access control (IAM), Add role assignment: give lucent-shield-audit the <b>Reader</b> role (and <b>Security Reader</b> for Defender). Nothing more."],
      fields: `<input name="tenantId" required maxlength="100" placeholder="Directory (tenant) ID" aria-label="Directory (tenant) ID" spellcheck="false"><input name="clientId" required maxlength="40" placeholder="Application (client) ID" aria-label="Application (client) ID" spellcheck="false"><input name="clientSecret" required type="password" maxlength="200" placeholder="Client secret Value" aria-label="Client secret value" autocomplete="new-password"><input name="subscriptionId" maxlength="40" placeholder="Subscription ID (if it can see more than one)" aria-label="Subscription ID" spellcheck="false">` },
    gcp: { name: "Google Cloud", unit: "project", intro: "Lucent Shield reviews a project's security settings with a read-only service account: roles granted to everyone, broad service accounts, firewall rules open to the internet, public buckets, old keys and Cloud SQL open to every address. It only reads.",
      steps: ["In IAM and Admin, Service accounts, create lucent-shield-audit in the project.", "Grant it only <b>Viewer</b> and <b>Security Reviewer</b>.", "Open it, Keys, Add key, Create new key, JSON. Paste the whole file below, then delete your downloaded copy."],
      fields: `<textarea name="key" required rows="4" placeholder='Paste the whole JSON key file: { "type": "service_account", ... }' aria-label="Service account JSON key" spellcheck="false"></textarea>` },
  };
  function otherCloudPanel(d, ctx, provider) {
    const P = CLOUD[provider], write = ctx.perms.includes("assets.write");
    const list = d.clouds.filter((c) => c.provider === provider);
    return `<div class="pnl adm-block intg"><div class="ph"><h3>${ic("globe", 16)} ${P.name}</h3>${list.length ? `<span class="tag secure">${list.length} connected</span>` : `<span class="tag secure">Available</span>`}</div>
      <p>${P.intro}</p>
      ${list.length ? `<div class="adm-table"><table><thead><tr><th>${P.unit === "project" ? "Project" : "Subscription"}</th><th>Access</th><th>Last assessed</th><th>State</th><th></th></tr></thead><tbody>${list.map((c) => `<tr data-cid="${esc(c.id)}" data-provider="${provider}"><td><b>${esc(c.name)}</b><div class="sub mono">${esc(c.accountId || "")}</div></td><td>${c.method === "federated" ? `<span class="tag secure">No secret stored</span>` : `<span class="mono">${esc(c.keyHint || "")}</span>`}</td><td>${c.lastScanAt ? timeAgo(c.lastScanAt) : "Not yet"}</td><td>${shieldTag(c.shield)}</td>
        <td>${write ? `<button class="linkbtn" data-cscan type="button">Assess now</button>${c.method === "federated" ? "" : `<button class="linkbtn" data-oreplace type="button">Replace ${provider === "gcp" ? "key" : "secret"}</button>`}` : ""}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${write && d.fed?.available ? `<details class="adv"><summary>Connect ${list.length ? "another" : "a"} ${P.unit} without a ${provider === "gcp" ? "key" : "secret"} (recommended)</summary>
        <p class="faint small">Your ${provider === "gcp" ? "project" : "app registration"} trusts short-lived tokens that Lucent Shield signs for your organisation only. Nothing secret is given to Lucent Shield.</p>
        <ol class="steps-small">${(provider === "azure" ? [
          "Create the app registration lucent-shield-audit (no client secret needed) and give it the <b>Reader</b> role on the subscription.",
          `In the registration, Certificates and secrets, Federated credentials, Add credential, scenario "Other issuer". Issuer: <b class="mono">${esc(d.fed.issuer)}</b>. Subject identifier: <b class="mono">${esc(d.fed.subject)}</b>. Audience: <b class="mono">${esc(d.fed.azureAudience)}</b>.`,
          "Copy the Directory (tenant) ID and Application (client) ID below.",
        ] : [
          `In IAM, Workload Identity Federation, create a pool (for example lucent-pool) and add an OpenID Connect provider. Issuer URL: <b class="mono">${esc(d.fed.issuer)}</b>. Audiences: the default. Attribute mapping: google.subject = assertion.sub. Attribute condition: <b class="mono">assertion.sub == '${esc(d.fed.subject)}'</b>.`,
          "Create the service account lucent-shield-audit with only <b>Viewer</b> and <b>Security Reviewer</b>.",
          `On that service account, Permissions, grant <b>Workload Identity User</b> to <b class="mono">principal://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/lucent-pool/subject/${esc(d.fed.subject)}</b>.`,
          "Copy the project ID, the provider's full name and the service account's email below.",
        ]).map((x) => `<li>${x}</li>`).join("")}</ol>
        <form class="cform" data-cloud="${provider}" data-fed="1">
          <input name="name" maxlength="100" placeholder="Name, e.g. Production" aria-label="Name">
          ${provider === "azure" ? `<input name="tenantId" required maxlength="100" placeholder="Directory (tenant) ID" aria-label="Directory (tenant) ID" spellcheck="false"><input name="clientId" required maxlength="40" placeholder="Application (client) ID" aria-label="Application (client) ID" spellcheck="false"><input name="subscriptionId" maxlength="40" placeholder="Subscription ID (if it can see more than one)" aria-label="Subscription ID" spellcheck="false">`
            : `<input name="projectId" required maxlength="40" placeholder="Project ID, e.g. kola-prod-01" aria-label="Project ID" spellcheck="false"><input name="provider" required maxlength="300" placeholder="projects/123…/locations/global/workloadIdentityPools/lucent-pool/providers/…" aria-label="Provider name" spellcheck="false"><input name="serviceAccount" required maxlength="120" placeholder="lucent-shield-audit@kola-prod-01.iam.gserviceaccount.com" aria-label="Service account email" spellcheck="false">`}
          ${deptSelect(ctx)}
          <label class="agree"><input type="checkbox" name="authorized"><span>This ${P.unit} is ours (or I am allowed to review it), and I permit Lucent Shield to read its security settings this way, now and on a schedule if monitored. This permission is recorded.</span></label>
          <button class="btn small" type="submit">Connect and assess</button><div class="err" role="alert"></div>
        </form>
      </details>` : ""}
      ${write ? `<details class="adv"><summary>Connect ${list.length ? "another" : "a"} ${P.unit} with a ${provider === "gcp" ? "key file" : "client secret"}</summary>
        <ol class="steps-small">${P.steps.map((x) => `<li>${x}</li>`).join("")}</ol>
        <form class="cform" data-cloud="${provider}">
          <input name="name" maxlength="100" placeholder="Name, e.g. Production" aria-label="Name">
          ${P.fields}
          ${deptSelect(ctx)}
          <label class="agree"><input type="checkbox" name="authorized"><span>This ${P.unit} is ours (or I am allowed to review it), and I permit Lucent Shield to read its security settings with this access, now and on a schedule if monitored. This permission is recorded.</span></label>
          <button class="btn small" type="submit">Connect and assess</button><div class="err" role="alert"></div>
        </form>
        <p class="adm-note">The ${provider === "gcp" ? "key" : "secret"} is encrypted before it is stored, never shown again, and used only to read.${d.fed?.available ? " Connecting without one, above, is safer." : ""}</p>
      </details>` : ""}
    </div>`;
  }

  function serversPanel(d, ctx) {
    const write = ctx.perms.includes("assets.write");
    const state = (x) => x.silentSince ? `<span class="tag exposed">Silent since ${timeAgo(x.silentSince)}</span>` : x.lastReportAt ? `<span class="tag secure">Reporting</span>` : `<span class="tag at_risk">Waiting for the agent</span>`;
    return `<div class="pnl adm-block intg"><div class="ph"><h3>${ic("server", 16)} Servers and Kubernetes clusters</h3>${d.servers.length ? `<span class="tag secure">${d.servers.length} added</span>` : `<span class="tag secure">Available</span>`}</div>
      <p>A small agent reads how Docker, or a Kubernetes cluster, is set up and reports every few minutes. Lucent Shield checks for risky settings: privileged containers, the container runtime's socket inside a workload, databases exposed to the internet, root users, cluster-admin given away, namespaces without network policies. The agent only reads, and never sends environment variables, secrets, files or logs.</p>
      ${d.servers.length ? `<div class="adm-table"><table><thead><tr><th>Server or cluster</th><th>Version</th><th>Workloads</th><th>Last report</th><th>Agent</th><th>State</th><th></th></tr></thead><tbody>${d.servers.map((x) => `<tr data-sid="${esc(x.id)}"><td><b>${esc(x.name)}</b><div class="sub">${x.platform === "kubernetes" ? "Kubernetes" : "Docker"}${x.hostname ? ` · <span class="mono">${esc(x.hostname)}</span>` : ""}</div></td><td>${esc(x.docker || "")}</td><td>${x.containers}</td><td>${x.lastReportAt ? timeAgo(x.lastReportAt) : "None yet"}</td><td>${state(x)}</td><td>${x.lastReportAt ? shieldTag(x.shield) : ""}</td>
        <td>${write ? `<button class="linkbtn" data-stoken type="button">New token</button>` : ""}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${write ? `<details class="adv" ${d.servers.length ? "" : "open"}><summary>Add a server or cluster</summary>
        <form id="srvForm" class="cform">
          <input name="name" required maxlength="100" placeholder="Name, e.g. lagos-web-1 or prod-cluster" aria-label="Name">
          <select name="platform" aria-label="Kind"><option value="docker">A server with Docker</option><option value="kubernetes">A Kubernetes cluster</option></select>
          ${deptSelect(ctx)}
          <label class="agree"><input type="checkbox" name="authorized"><span>This server is ours (or I am allowed to review it), and I permit Lucent Shield to receive reports about its containers from the agent for as long as it runs. This permission is recorded.</span></label>
          <button class="btn small" type="submit">Add and show the commands</button><div class="err" id="srvErr" role="alert"></div>
        </form></details>` : ""}
    </div>`;
  }

  /** The token and commands, shown once. */
  function showAgentCommands(title, r) {
    const dr = h.drawer(`<h2>${esc(title)}</h2>
      <div class="pnl verdict">${ic("key", 18)}<div><b>Copy this now.</b> The token is shown only once. Anyone with it can send reports for this server, so treat it like a password.</div></div>
      ${r.platform === "kubernetes" ? `<h3 class="fh3">Inside the cluster (recommended)</h3><pre class="cmd" id="cmdK8s">${esc(r.run.kubernetes)}</pre><button class="ghost small" data-copy="cmdK8s" type="button">Copy</button>
      <h3 class="fh3">Or from your computer, through kubectl proxy</h3><pre class="cmd" id="cmdProxy">${esc(r.run.proxy)}</pre><button class="ghost small" data-copy="cmdProxy" type="button">Copy</button>
      <p class="faint small">The manifest creates a namespace, a role that can only get and list pods, services, namespaces, network policies and cluster role bindings (never secrets or config maps), and the agent as a small pod that runs as non-root with a read-only filesystem. Read it before applying it: <a href="/agent/kubernetes.yaml" target="_blank" rel="noopener">kubernetes.yaml</a>. The cluster appears here after its first report.</p>` : `<h3 class="fh3">With Docker (recommended)</h3><pre class="cmd" id="cmdDocker">${esc(r.run.docker)}</pre><button class="ghost small" data-copy="cmdDocker" type="button">Copy</button>
      <h3 class="fh3">Or with Node.js 18+ directly</h3><pre class="cmd" id="cmdNode">${esc(r.run.node)}</pre><button class="ghost small" data-copy="cmdNode" type="button">Copy</button>
      <p class="faint small">The agent reads Docker through its socket, which is as powerful as administrator rights on the server, even read-only. To limit it, run a read-only Docker socket proxy that allows only listing containers, images, version and info, and set DOCKER_HOST=tcp://proxy:2375 for the agent. It reports every ${Math.round((r.intervalSec || 300) / 60)} minutes; the server appears here after its first report.</p>`}`);
    dr.querySelectorAll("[data-copy]").forEach((b) => { b.onclick = async () => { try { await navigator.clipboard.writeText(dr.querySelector("#" + b.dataset.copy).textContent); b.textContent = "Copied"; } catch { b.textContent = "Select and copy"; } }; });
  }

  function wireCloud(el, ctx, reload) {
    const val = (f, n) => (f.querySelector(`[name=${n}]`)?.value || "").trim();
    const aws = el.querySelector("#awsForm");
    if (aws) aws.onsubmit = async (e) => {
      e.preventDefault();
      const err = el.querySelector("#awsErr"), btn = aws.querySelector("button[type=submit]");
      err.textContent = ""; btn.disabled = true; btn.textContent = "Checking the key…";
      try {
        const a = (await api("/api/v1/cloud/aws", { method: "POST", body: { name: val(aws, "name"), accessKeyId: val(aws, "accessKeyId"), secretAccessKey: aws.secretAccessKey.value.trim(), regions: val(aws, "regions"), departmentId: val(aws, "departmentId") || null, authorized: aws.authorized.checked } })).asset;
        aws.secretAccessKey.value = "";
        btn.textContent = "Assessing the account…";
        try { await api(`/api/assets/${a.id}/scan`, { method: "POST", body: { authorized: true } }); } catch (ex) { alert(ex.message); }
        reload();
      } catch (ex) { err.textContent = ex.message; btn.disabled = false; btn.textContent = "Connect and assess"; }
    };
    el.querySelectorAll("[data-cscan]").forEach((b) => { b.onclick = async () => {
      if (!confirm("Assess this AWS account now with its read-only key? This permission is recorded.")) return;
      b.disabled = true; b.textContent = "Assessing…";
      try { await api(`/api/assets/${b.closest("tr").dataset.cid}/scan`, { method: "POST", body: { authorized: true } }); } catch (ex) { alert(ex.message); }
      reload();
    }; });
    el.querySelectorAll("[data-ckey]").forEach((b) => { b.onclick = async () => {
      const id = b.closest("tr").dataset.cid;
      const ok = await confirmBox({ title: "Replace the access key", body: `<p>Use a new read-only key for the same AWS account. The old one is forgotten; deactivate it in AWS afterwards.</p><label class="lf">Access key ID<input id="rkId" autocomplete="off" spellcheck="false"></label><label class="lf">Secret access key<input id="rkSecret" type="password" autocomplete="new-password"></label>`, go: "Replace" });
      if (!ok) return;
      try { await api(`/api/v1/cloud/${id}/credentials`, { method: "POST", body: { accessKeyId: document.getElementById("rkId")?.value.trim(), secretAccessKey: document.getElementById("rkSecret")?.value.trim() } }); reload(); } catch (ex) { alert(ex.message); }
    }; });
    const tpl = el.querySelector("#awsTpl");
    if (tpl) tpl.onclick = async () => {
      const s = await api("/api/v1/cloud/aws/setup");
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([JSON.stringify(s.template, null, 2)], { type: "application/json" }));
      a.download = "lucent-shield-role.json"; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    };
    const role = el.querySelector("#awsRoleForm");
    if (role) role.onsubmit = async (e) => {
      e.preventDefault();
      const err = el.querySelector("#awsRoleErr"), btn = role.querySelector("button[type=submit]");
      err.textContent = ""; btn.disabled = true; btn.textContent = "Trying the role…";
      try {
        const a = (await api("/api/v1/cloud/aws/role", { method: "POST", body: { name: val(role, "name"), roleArn: val(role, "roleArn"), regions: val(role, "regions"), departmentId: val(role, "departmentId") || null, authorized: role.authorized.checked } })).asset;
        btn.textContent = "Assessing the account…";
        try { await api(`/api/assets/${a.id}/scan`, { method: "POST", body: { authorized: true } }); } catch (ex) { alert(ex.message); }
        reload();
      } catch (ex) { err.textContent = ex.message; btn.disabled = false; btn.textContent = "Connect and assess"; }
    };
    el.querySelectorAll("[data-crole]").forEach((b) => { b.onclick = async () => {
      const ok = await confirmBox({ title: "Switch to a role", body: `<p>Create the LucentShieldAudit role in this account (steps above), then paste its ARN. Once it works, the stored key is deleted.</p><label class="lf">Role ARN<input id="swRole" spellcheck="false" placeholder="arn:aws:iam::123456789012:role/LucentShieldAudit"></label>`, go: "Switch" });
      if (!ok) return;
      try { const r = await api(`/api/v1/cloud/${b.closest("tr").dataset.cid}/role`, { method: "POST", body: { roleArn: document.getElementById("swRole")?.value.trim() } }); alert(r.note); reload(); } catch (ex) { alert(ex.message); }
    }; });
    el.querySelectorAll("form[data-cloud]").forEach((f) => { f.onsubmit = async (e) => {
      e.preventDefault();
      const provider = f.dataset.cloud, err = f.querySelector(".err"), btn = f.querySelector("button[type=submit]");
      err.textContent = ""; btn.disabled = true; btn.textContent = "Checking the access…";
      const body = { name: val(f, "name"), departmentId: val(f, "departmentId") || null, authorized: f.authorized.checked };
      if (f.dataset.fed) Object.assign(body, provider === "azure" ? { federated: true, tenantId: val(f, "tenantId"), clientId: val(f, "clientId"), subscriptionId: val(f, "subscriptionId") } : { federated: true, projectId: val(f, "projectId"), provider: val(f, "provider"), serviceAccount: val(f, "serviceAccount") });
      else if (provider === "azure") Object.assign(body, { tenantId: val(f, "tenantId"), clientId: val(f, "clientId"), clientSecret: f.clientSecret.value.trim(), subscriptionId: val(f, "subscriptionId") });
      else body.key = f.key.value.trim();
      try {
        const a = (await api(`/api/v1/cloud/${provider}`, { method: "POST", body })).asset;
        if (f.clientSecret) f.clientSecret.value = ""; if (f.key) f.key.value = "";
        btn.textContent = "Assessing…";
        try { await api(`/api/assets/${a.id}/scan`, { method: "POST", body: { authorized: true } }); } catch (ex) { alert(ex.message); }
        reload();
      } catch (ex) {
        err.textContent = ex.message + (ex.data?.subscriptions ? ` ${ex.data.subscriptions.map((s) => `${s.name}: ${s.id}`).join("; ")}` : "");
        btn.disabled = false; btn.textContent = "Connect and assess";
      }
    }; });
    el.querySelectorAll("[data-oreplace]").forEach((b) => { b.onclick = async () => {
      const tr = b.closest("tr"), provider = tr.dataset.provider;
      const ok = await confirmBox({ title: provider === "gcp" ? "Replace the key" : "Replace the secret", body: provider === "gcp" ? `<p>Paste a new JSON key for the same service account. Delete the old key in Google Cloud afterwards.</p><label class="lf">JSON key<textarea id="rpKey" rows="4" spellcheck="false"></textarea></label>` : `<p>Enter the app registration's details with a new client secret.</p><label class="lf">Directory (tenant) ID<input id="rpTenant" spellcheck="false"></label><label class="lf">Application (client) ID<input id="rpClient" spellcheck="false"></label><label class="lf">Client secret Value<input id="rpSecret" type="password" autocomplete="new-password"></label>`, go: "Replace" });
      if (!ok) return;
      const body = provider === "gcp" ? { key: document.getElementById("rpKey")?.value.trim() } : { tenantId: document.getElementById("rpTenant")?.value.trim(), clientId: document.getElementById("rpClient")?.value.trim(), clientSecret: document.getElementById("rpSecret")?.value.trim() };
      try { await api(`/api/v1/cloud/${tr.dataset.cid}/credentials`, { method: "POST", body }); reload(); } catch (ex) { alert(ex.message); }
    }; });
    const srv = el.querySelector("#srvForm");
    if (srv) srv.onsubmit = async (e) => {
      e.preventDefault();
      const err = el.querySelector("#srvErr"); err.textContent = "";
      try {
        const r = await api("/api/v1/agents", { method: "POST", body: { name: val(srv, "name"), platform: val(srv, "platform"), departmentId: val(srv, "departmentId") || null, authorized: srv.authorized.checked } });
        reload(); showAgentCommands(`Install the agent on ${r.asset.name}`, r);
      } catch (ex) { err.textContent = ex.message; if (ex.code === "plan_limit") h.openPlans(); }
    };
    el.querySelectorAll("[data-stoken]").forEach((b) => { b.onclick = async () => {
      if (!confirm("Make a new token for this server? The old one stops working at once, so restart the agent with the new one.")) return;
      try { const r = await api(`/api/v1/agents/${b.closest("tr").dataset.sid}/token`, { method: "POST" }); showAgentCommands("New token", r); } catch (ex) { alert(ex.message); }
    }; });
  }

  /* ---------------- Bash Cloud sign-on and "protect your application" ---------------- */
  /** Called on /sso/bashcloud#t=…: hands the signed message to the server, never keeps it in the address. */
  async function sso(token) {
    history.replaceState(null, "", "/");
    root.innerHTML = `<div class="login solo"><main class="formside"><div class="box"><div class="emblem small" aria-hidden="true"><div class="sweep"></div><div class="orb o1"><i></i></div><div class="halo"></div><img src="/logo-mark.png" alt=""></div><h1>Signing you in from Bash Cloud…</h1></div></main></div>`;
    try {
      const r = await api("/api/v1/sso/bashcloud", { method: "POST", body: { token } });
      if (r.needLink) return { link: r.email };
      return { ok: true, created: r.created };
    } catch (ex) {
      root.innerHTML = `<div class="login"><div class="box"><h1>That did not work</h1><p>${esc(ex.message)}</p><a class="btn" href="/">Go to Lucent Shield</a></div></div>`;
      return { failed: true };
    }
  }

  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  function protectView(app, onDone) {
    root.innerHTML = `<div class="login onboard"><div class="box wide protect">
      <div class="pill"><span class="d"></span>From Bash Cloud</div>
      <h1>Let's protect your application</h1>
      <div class="appcard"><div class="ac-ic">${ic("globe", 22)}</div><div><b>${esc(app.name)}</b><div class="mono sub">${esc(app.url)}</div>${app.commit ? `<div class="sub">Version ${esc(String(app.commit).slice(0, 7))}${app.branch ? ` on ${esc(app.branch)}` : ""}</div>` : ""}</div></div>
      <p>Lucent Shield will register this app, assess it from the outside, and keep monitoring it. Apps you deploy on Bash Cloud later are connected and assessed the same way, without asking again. Bash Cloud vouches that you own it, so there is nothing to verify.</p>
      <div class="pnl note-pnl">${ic("server", 16)}<div><b>What Bash Cloud shares with Lucent Shield.</b> Your app's name, address and domains; its repository address, branch and deployed version; failed deployments and crashes; and a summary of the attacks the shield blocked. Not your code, your database, your secrets or your visitors' data. Lucent Shield reads your code only if you add the repository yourself, and never changes your app unless you allow repairs in Bash Cloud.</div></div>
      <label class="agree"><input type="checkbox" id="pAgree"><span>I own this application and permit Lucent Shield to assess it, and the apps I deploy on Bash Cloud from now on, using read-only checks, as set out in the <a href="/terms" target="_blank" rel="noopener">terms</a>. This permission is recorded.</span></label>
      <div class="arow"><button class="ghost" id="pLater" type="button">Maybe later</button><button class="btn" id="pGo" type="button" disabled>Integrate application</button></div>
      <ol class="steps" id="pSteps" hidden></ol>
      <div class="err" id="pErr" role="alert"></div>
    </div></div>`;
    const go = document.getElementById("pGo");
    document.getElementById("pAgree").onchange = (e) => { go.disabled = !e.target.checked; };
    document.getElementById("pLater").onclick = async () => { await api("/api/v1/integrations/bashcloud/later", { method: "POST" }).catch(() => {}); onDone(); };
    go.onclick = async () => {
      go.disabled = true;
      document.getElementById("pLater").hidden = true;
      const list = document.getElementById("pSteps");
      list.hidden = false;
      const LABELS = ["Connecting to Bash Cloud", "Verifying the deployment", "Registering the application", "Recording your permission", "Running the first security assessment", "Turning on monitoring"];
      list.innerHTML = LABELS.map((l, i) => `<li data-i="${i}" class="${i === 0 ? "run" : ""}"><span class="sd"></span><div><b>${l}</b><div class="sub"></div></div></li>`).join("");
      let r;
      try { r = await api("/api/v1/integrations/bashcloud/integrate", { method: "POST" }); }
      catch (ex) { document.getElementById("pErr").textContent = ex.message; go.disabled = false; return; }
      // Show each step as the server reported it, in order. Steps it did not reach stay grey.
      const items = [...list.children];
      for (let i = 0; i < items.length; i++) {
        const s = r.steps[i];
        items[i].className = s ? (s.ok ? "ok" : "bad") : "skip";
        if (s) items[i].querySelector(".sub").textContent = s.detail;
        if (items[i + 1] && r.steps[i + 1]) items[i + 1].className = "run";
        await wait(s ? 420 : 0);
      }
      const box = root.querySelector(".protect");
      if (r.ok) {
        box.insertAdjacentHTML("beforeend", `<div class="pnl verdict ok">${ic("shield", 18)}<div><b>Your application is now connected.</b> ${esc(r.asset.name)} is in your overview.</div></div><button class="btn" id="pEnter" type="button">Open my dashboard</button>`);
        document.getElementById("pEnter").onclick = () => onDone(r.asset.id);
      } else {
        box.insertAdjacentHTML("beforeend", `<div class="pnl verdict bad">${ic("alert", 18)}<div><b>Not connected yet.</b> Fix what is shown above, then open Lucent Shield from Bash Cloud again.</div></div><button class="btn" id="pEnter" type="button">Continue to the dashboard</button>`);
        document.getElementById("pEnter").onclick = () => onDone();
      }
    };
  }

  /* ---------------- findings ---------------- */
  const SEV = ["critical", "high", "medium", "low"];
  const FSTATUS = { open: ["exposed", "Open"], in_progress: ["at_risk", "In progress"], accepted: ["new", "Risk accepted"], fixed: ["secure", "Fixed"] };
  const days = (iso) => Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / 86_400_000));
  async function findingsView(el, ctx, keep) {
    const st = keep || { status: "active", severity: "", assignee: "", q: "", offset: 0 };
    if (!keep) el.innerHTML = `<div class="empty">Loading…</div>`;
    const qs = new URLSearchParams({ status: st.status, limit: "50", offset: String(st.offset) });
    if (st.severity) qs.set("severity", st.severity);
    if (st.assignee) qs.set("assignee", st.assignee);
    if (st.q) qs.set("q", st.q);
    let d, m;
    try { [d, m] = await Promise.all([api(`/api/v1/findings?${qs}`), api("/api/v1/findings/metrics")]); } catch (ex) { el.innerHTML = `<div class="empty">${esc(ex.message)}</div>`; return; }
    const row = (f) => `<tr class="click" data-fid="${esc(f.id)}"><td><span class="sev ${f.severity}">${f.severity}</span></td><td><b>${esc(f.title)}</b><div class="sub mono">${esc(f.location || "")}${f.line ? `:${f.line}` : ""}</div></td>
      <td>${esc(f.assetName)}</td><td><span class="tag ${FSTATUS[f.status][0]}">${FSTATUS[f.status][1]}</span></td><td>${f.assigneeEmail ? esc(f.assigneeEmail) : `<span class="faint">Nobody</span>`}</td>
      <td>${f.status === "fixed" ? `fixed ${timeAgo(f.fixedAt)}` : `${days(f.firstSeen)} ${days(f.firstSeen) === 1 ? "day" : "days"}`}</td></tr>`;
    if (keep && st.offset > 0) {
      el.querySelector("#fBody").insertAdjacentHTML("beforeend", d.findings.map(row).join(""));
      const more = el.querySelector("#fMore");
      if (st.offset + d.findings.length >= d.total) more.remove();
      wireRows(el, ctx, st);
      return;
    }
    const tile = (n, label, sub, cls = "") => `<div class="ftile ${cls}"><div class="n">${n}</div><div class="l">${label}</div>${sub ? `<div class="s">${sub}</div>` : ""}</div>`;
    el.innerHTML = `
      <div class="pg-head"><div><h2>Findings</h2><p class="muted">Every problem the assessments found in ${esc(ctx.org.name)}, with who is on it. A finding is marked fixed only when a later assessment no longer finds it.</p></div></div>
      <div class="ftiles">
        ${tile(m.active, "Open", SEV.filter((s) => m.activeBySeverity[s]).map((s) => `${m.activeBySeverity[s]} ${s}`).join(", ") || "Nothing open", m.activeBySeverity.critical + m.activeBySeverity.high ? "bad" : "ok")}
        ${tile(m.inProgress, "In progress", `${m.unassignedActive} open with nobody assigned`)}
        ${tile(m.fixedLast30, "Fixed in 30 days", "confirmed by a later assessment", m.fixedLast30 ? "ok" : "")}
        ${tile(m.meanDaysToFix === null ? "–" : `${m.meanDaysToFix} d`, "Average time to fix", m.fixesMeasured ? `over ${m.fixesMeasured} ${m.fixesMeasured === 1 ? "fix" : "fixes"} in 90 days` : "appears after the first fix")}
        ${tile(m.oldestCriticalOrHighDays === null ? "–" : `${m.oldestCriticalOrHighDays} d`, "Oldest critical or high", m.oldestCriticalOrHighDays === null ? "none open" : "still open", m.oldestCriticalOrHighDays ? "bad" : "")}
      </div>
      <form class="ffilter" id="fFilter">
        <select name="status" aria-label="Status">${[["active", "Open and in progress"], ["open", "Open"], ["in_progress", "In progress"], ["accepted", "Risk accepted"], ["fixed", "Fixed"], ["all", "All"]].map(([v, l]) => `<option value="${v}" ${st.status === v ? "selected" : ""}>${l}</option>`).join("")}</select>
        <select name="severity" aria-label="Severity"><option value="">Any severity</option>${SEV.map((s) => `<option value="${s}" ${st.severity === s ? "selected" : ""}>${s[0].toUpperCase() + s.slice(1)}</option>`).join("")}</select>
        <select name="assignee" aria-label="Assigned to"><option value="">Anyone</option><option value="me" ${st.assignee === "me" ? "selected" : ""}>Assigned to me</option><option value="none" ${st.assignee === "none" ? "selected" : ""}>Nobody assigned</option></select>
        <input name="q" type="search" placeholder="Search title or file" value="${esc(st.q)}" aria-label="Search">
      </form>
      <div class="pnl adm-block"><div class="adm-table"><table><thead><tr><th>Severity</th><th>Finding</th><th>Asset</th><th>Status</th><th>Assigned to</th><th>Age</th></tr></thead>
        <tbody id="fBody">${d.findings.map(row).join("") || `<tr><td colspan="6">${st.status === "active" && !st.severity && !st.q && !st.assignee ? "Nothing open. Findings appear here after an assessment." : "No findings match."}</td></tr>`}</tbody></table></div>
        ${d.total > d.findings.length ? `<button class="ghost small" id="fMore" type="button">Show more (${d.total - d.findings.length})</button>` : ""}</div>`;
    const form = el.querySelector("#fFilter");
    let t;
    const apply = () => findingsView(el, ctx, { status: form.status.value, severity: form.severity.value, assignee: form.assignee.value, q: form.q.value.trim(), offset: 0 });
    form.onchange = apply;
    form.q.oninput = () => { clearTimeout(t); t = setTimeout(apply, 300); };
    form.onsubmit = (e) => { e.preventDefault(); apply(); };
    const more = el.querySelector("#fMore");
    if (more) more.onclick = () => { st.offset += 50; findingsView(el, ctx, st); };
    wireRows(el, ctx, st);
  }
  function wireRows(el, ctx, st) {
    el.querySelectorAll("[data-fid]").forEach((r) => { r.onclick = () => openFinding(r.dataset.fid, ctx, () => findingsView(el, ctx, { ...st, offset: 0 })); });
  }

  async function openFinding(id, ctx, onChange) {
    let f, members = [];
    try { f = (await api(`/api/v1/findings/${id}`)).finding; members = (await api("/api/orgs/current/members")).members; } catch (ex) { return alert(ex.message); }
    const write = ctx.perms.includes("assets.write");
    const boss = ctx.role === "owner" || ctx.role === "admin";
    const d = h.drawer(`<h2>${esc(f.title)}</h2>
      <div class="sub">${esc(f.assetName)} · ${esc(f.location || "")}${f.line ? `:${f.line}` : ""}</div>
      <div class="fmeta"><span class="sev ${f.severity}">${f.severity}</span><span class="tag ${FSTATUS[f.status][0]}">${FSTATUS[f.status][1]}</span><span class="faint">First found ${new Date(f.firstSeen).toLocaleDateString()} · last seen ${timeAgo(f.lastSeen)}</span></div>
      ${f.evidence ? `<pre>${esc(f.evidence)}</pre>` : ""}
      <div class="detail">${esc(f.detail)}</div>
      <div class="fix"><b>How to fix:</b> ${esc(f.remediation)}</div>
      ${f.status === "accepted" && f.acceptedReason ? `<div class="pnl note-pnl">${ic("key", 16)}<div><b>Risk accepted:</b> ${esc(f.acceptedReason)}</div></div>` : ""}
      ${write && f.status !== "fixed" ? `<div class="fctl">
        <label>Status<select id="fStatus">${["open", "in_progress", ...(boss ? ["accepted"] : [])].map((s) => `<option value="${s}" ${f.status === s ? "selected" : ""}>${FSTATUS[s][1]}</option>`).join("")}${f.status === "accepted" && !boss ? `<option value="accepted" selected>Risk accepted</option>` : ""}</select></label>
        <label>Assigned to<select id="fWho"><option value="">Nobody</option>${members.map((mm) => `<option value="${esc(mm.userId)}" ${f.assigneeId === mm.userId ? "selected" : ""}>${esc(mm.name)} (${esc(mm.email)})</option>`).join("")}</select></label>
        <div id="fReason" hidden><label class="lf">Why is this risk accepted?<textarea rows="2" maxlength="500" placeholder="For example: the key is disabled; the file is kept for history."></textarea></label><button class="btn small" id="fAccept" type="button">Accept the risk</button></div>
        <p class="faint small">It will show as fixed once an assessment no longer finds it.</p></div>` : f.status === "fixed" ? `<div class="pnl verdict ok">${ic("shield", 18)}<div><b>Confirmed fixed</b> by the assessment of ${new Date(f.fixedAt).toLocaleDateString()}. If it comes back, it reopens automatically.</div></div>` : ""}
      <div class="err" id="fErr" role="alert"></div>
      <h3 class="fh3">History</h3>
      <ol class="fhist">${f.history.map((e) => `<li><span class="when">${new Date(e.at).toLocaleString()}</span> ${e.actorEmail ? `<b>${esc(e.actorEmail)}</b>` : `<b>Lucent Shield</b>`}: ${esc(e.text)}</li>`).join("")}</ol>
      ${ctx.role !== "viewer" ? `<form id="fCom" class="fcom"><input name="text" maxlength="1000" placeholder="Add a note for the team" aria-label="Note"><button class="ghost small" type="submit">Add</button></form>` : ""}`);
    const err = d.querySelector("#fErr");
    const patch = async (body) => {
      err.textContent = "";
      try { await api(`/api/v1/findings/${id}`, { method: "PATCH", body }); d.close(); onChange(); openFinding(id, ctx, onChange); }
      catch (ex) { err.textContent = ex.message; }
    };
    const s = d.querySelector("#fStatus");
    if (s) s.onchange = () => {
      if (s.value === "accepted") { d.querySelector("#fReason").hidden = false; return; }
      d.querySelector("#fReason").hidden = true;
      patch({ status: s.value });
    };
    const acc = d.querySelector("#fAccept");
    if (acc) acc.onclick = () => patch({ status: "accepted", reason: d.querySelector("#fReason textarea").value });
    const who = d.querySelector("#fWho");
    if (who) who.onchange = () => patch({ assigneeId: who.value || null });
    const c = d.querySelector("#fCom");
    if (c) c.onsubmit = async (e) => {
      e.preventDefault();
      try { await api(`/api/v1/findings/${id}/comments`, { method: "POST", body: { text: c.text.value } }); d.close(); openFinding(id, ctx, onChange); }
      catch (ex) { err.textContent = ex.message; }
    };
  }

  /* ---------------- incidents (Detective) ---------------- */
  const ISTATUS = { open: ["exposed", "Open"], investigating: ["at_risk", "Investigating"], resolved: ["secure", "Resolved"] };
  async function incidentsView(el, ctx, status = "active") {
    el.innerHTML = `<div class="empty">Loading…</div>`;
    let d, m;
    try { [d, m] = await Promise.all([api(`/api/v1/incidents?status=${status}`), api("/api/v1/incidents/metrics")]); } catch (ex) { el.innerHTML = `<div class="empty">${esc(ex.message)}</div>`; return; }
    const CLS = m.classes;
    const tile = (n, label, sub, cls = "") => `<div class="ftile ${cls}"><div class="n">${n}</div><div class="l">${label}</div>${sub ? `<div class="s">${sub}</div>` : ""}</div>`;
    el.innerHTML = `
      <div class="pg-head"><div><h2>Incidents</h2><p class="muted">Detective groups what Bash Cloud and the assessments report (attacks, crashes, failed deployments, new weaknesses) into incidents, and explains each with its evidence. It uses fixed rules, not AI, and only a person can confirm a security incident.</p></div></div>
      <div class="ftiles">
        ${tile(m.active, "Active incidents", SEV.filter((x) => m.activeBySeverity[x]).map((x) => `${m.activeBySeverity[x]} ${x}`).join(", ") || "None", m.activeBySeverity.critical + m.activeBySeverity.high ? "bad" : m.active ? "" : "ok")}
        ${tile(m.attacksBlocked24h, "Attacks blocked in 24 hours", "by Lucent Shield on Bash Cloud", m.attacksBlocked24h ? "ok" : "")}
        ${tile(m.signals24h, "Signals in 24 hours", "everything Detective looked at")}
        ${tile(m.meanHoursToResolve === null ? "–" : `${m.meanHoursToResolve} h`, "Average time to resolve", m.resolved90 ? `over ${m.resolved90} in 90 days` : "appears after the first one is resolved")}
      </div>
      <div class="ffilter"><select id="iStatus" aria-label="Status">${[["active", "Open and investigating"], ["open", "Open"], ["investigating", "Investigating"], ["resolved", "Resolved"], ["all", "All"]].map(([v, l]) => `<option value="${v}" ${status === v ? "selected" : ""}>${l}</option>`).join("")}</select></div>
      <div class="pnl adm-block"><div class="adm-table"><table><thead><tr><th>Severity</th><th>Incident</th><th>Kind</th><th>Status</th><th>Signals</th><th>Last activity</th></tr></thead><tbody>
        ${d.incidents.map((i) => `<tr class="click" data-iid="${esc(i.id)}"><td><span class="sev ${i.severity}">${i.severity}</span></td><td><b>${esc(i.diagnosis.title)}</b><div class="sub">${esc(i.assetName)}${i.diagnosis.humanReview?.needed && i.status !== "resolved" ? " · needs a person" : ""}</div></td>
          <td>${esc(CLS[i.classification])}</td><td><span class="tag ${ISTATUS[i.status][0]}">${ISTATUS[i.status][1]}</span></td><td>${i.signals}</td><td>${timeAgo(i.updatedAt)}</td></tr>`).join("") || `<tr><td colspan="6">${status === "active" ? "No incidents. Detective is watching what Bash Cloud and the assessments report." : "None."}</td></tr>`}
      </tbody></table></div></div>`;
    el.querySelector("#iStatus").onchange = (e) => incidentsView(el, ctx, e.target.value);
    el.querySelectorAll("[data-iid]").forEach((r) => { r.onclick = () => openIncident(r.dataset.iid, ctx, CLS, () => incidentsView(el, ctx, status)); });
  }

  async function openIncident(id, ctx, CLS, onChange) {
    let i;
    try { i = (await api(`/api/v1/incidents/${id}`)).incident; } catch (ex) { return alert(ex.message); }
    const g = i.diagnosis;
    const write = ctx.perms.includes("assets.write");
    const boss = ctx.role === "owner" || ctx.role === "admin";
    const d = h.drawer(`<h2>${esc(g.title)}</h2>
      <div class="sub">${esc(i.assetName)} · opened ${new Date(i.openedAt).toLocaleString()}</div>
      <div class="fmeta"><span class="sev ${i.severity}">${i.severity}</span><span class="tag ${ISTATUS[i.status][0]}">${ISTATUS[i.status][1]}</span><span class="tag new">${esc(CLS[i.classification])}</span><span class="faint">${i.signals} ${i.signals === 1 ? "signal" : "signals"} · explained by rules, not AI</span></div>
      ${g.humanReview?.needed && i.status !== "resolved" ? `<div class="pnl verdict bad">${ic("alert", 18)}<div><b>A person should look at this.</b> ${esc(g.humanReview.why)}</div></div>` : ""}
      <p>${esc(g.summary)}</p>
      <h3 class="fh3">Evidence</h3><ul class="ilist">${g.evidence.map((e) => `<li>${esc(e.text)}</li>`).join("")}</ul>
      <h3 class="fh3">Most likely cause <span class="conf ${g.confidence.level}">${esc(g.confidence.level)} confidence</span></h3><p>${esc(g.probableCause)}</p><p class="faint small">${esc(g.confidence.why)}</p>
      <h3 class="fh3">Other possible explanations</h3><ul class="ilist">${g.alternatives.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
      <h3 class="fh3">What to do</h3><ol class="ilist">${g.nextSteps.map((x) => `<li>${esc(x)}</li>`).join("")}</ol>
      <div id="iRepairs"></div>
      ${i.resolution ? `<div class="pnl verdict ok">${ic("shield", 18)}<div><b>Resolved:</b> ${esc(i.resolution)}</div></div>` : ""}
      ${write ? `<div class="fctl">
        <label>Status<select id="iSt">${["open", "investigating", "resolved"].map((x) => `<option value="${x}" ${i.status === x ? "selected" : ""}>${ISTATUS[x][1]}</option>`).join("")}</select></label>
        <label>Kind<select id="iCl">${Object.entries(CLS).filter(([k]) => boss || k !== "confirmed_incident" || i.classification === k).map(([k, v]) => `<option value="${k}" ${i.classification === k ? "selected" : ""}>${esc(v)}</option>`).join("")}</select></label>
        <label class="lf">Note (needed to confirm an incident or resolve a serious one)<textarea id="iNote" rows="2" maxlength="1000"></textarea></label>
        <button class="btn small" id="iSave" type="button">Save</button></div>` : ""}
      <div class="err" id="iErr" role="alert"></div>
      <h3 class="fh3">Timeline</h3>
      <ol class="fhist">${i.timeline.map((e) => `<li><span class="when">${new Date(e.at).toLocaleString()}</span> <b>${esc(e.actorEmail || "Detective")}</b>: ${esc(e.text)}</li>`).join("")}</ol>
      ${i.signalList.length ? `<details class="adv"><summary>Raw signals (${i.signalList.length})</summary><pre class="raw">${esc(JSON.stringify(i.signalList.map((x) => ({ at: x.at, from: x.source, type: x.type, data: x.data })), null, 2))}</pre></details>` : ""}`);
    api(`/api/v1/remediations?incident=${id}`).then((x) => {
      const box = d.querySelector("#iRepairs");
      if (!box || !x.remediations.length) return;
      box.innerHTML = `<h3 class="fh3">Repairs</h3>${x.remediations.map((r) => `<button class="ghost small repair-link" data-rid="${esc(r.id)}" type="button">${esc(r.action)} · ${esc(RSTAT[r.status][1])}</button>`).join(" ")}`;
      box.querySelectorAll("[data-rid]").forEach((b) => { b.onclick = () => { d.close(); openRemediation(b.dataset.rid, ctx, onChange); }; });
    }).catch(() => {});
    const save = d.querySelector("#iSave");
    if (save) save.onclick = async () => {
      const body = { note: d.querySelector("#iNote").value };
      const st = d.querySelector("#iSt").value, cl = d.querySelector("#iCl").value;
      if (st !== i.status) body.status = st;
      if (cl !== i.classification) body.classification = cl;
      try { await api(`/api/v1/incidents/${id}`, { method: "PATCH", body }); d.close(); onChange(); openIncident(id, ctx, CLS, onChange); }
      catch (ex) { d.querySelector("#iErr").textContent = ex.message; }
    };
  }

  /* ---------------- Self-Healer (remediation) ---------------- */
  const RSTAT = { proposed: ["at_risk", "Waiting for approval"], approved: ["at_risk", "Approved"], executing: ["at_risk", "Running"], succeeded: ["secure", "Done"], failed: ["exposed", "Failed"], rejected: ["new", "Rejected"], cancelled: ["new", "Cancelled"], blocked: ["exposed", "Blocked"] };
  const RISK = { low: "low", medium: "medium", high: "high", critical: "critical" };
  async function healerView(el, ctx) {
    el.innerHTML = `<div class="empty">Loading…</div>`;
    let a, l, assets;
    try { [a, l, assets] = await Promise.all([api("/api/v1/automation"), api("/api/v1/remediations?status=all"), api("/api/assets")]); } catch (ex) { el.innerHTML = `<div class="empty">${esc(ex.message)}</div>`; return; }
    const pol = a.policy, ACT = a.actions;
    const bc = assets.assets.filter((x) => x.provider === "bashcloud");
    const write = ctx.perms.includes("assets.write");
    const off = a.globalOff || !pol.enabled;
    el.innerHTML = `
      <div class="pg-head"><div><h2>Remediation</h2><p class="muted">Self-Healer repairs apps on Bash Cloud (restart, roll back, block attacks, take offline) only through your policy: each repair has a risk level, the approvals it needs, a health check before and after, and an undo. Bash Cloud also needs your permission on its Security page.</p></div></div>
      ${off ? `<div class="pnl verdict bad">${ic("alert", 18)}<div><b>Emergency switch on.</b> ${a.globalOff ? "The platform administrator stopped all repairs on this installation." : "Repairs are stopped for this organisation."} Nothing will run until it is turned back on.</div></div>` : ""}
      <div class="adm-cols">
        <div class="pnl adm-block"><div class="ph"><h3>${ic("key", 16)} Policy</h3></div>
          <label class="pol"><input type="checkbox" data-pol="enabled" ${pol.enabled ? "checked" : ""} ${a.canChange ? "" : "disabled"}><span><b>Repairs allowed</b>: turn this off to stop every repair at once (emergency switch).</span></label>
          <label class="pol"><input type="checkbox" data-pol="autoLow" ${pol.autoLow ? "checked" : ""} ${a.canChange ? "" : "disabled"}><span><b>Run low-risk repairs at once</b> when Detective proposes them (blocking attacks, restarting). Otherwise they wait for one approval.</span></label>
          <label class="pol"><input type="checkbox" data-pol="autoMedium" ${pol.autoMedium ? "checked" : ""} ${a.canChange ? "" : "disabled"}><span><b>Run medium-risk repairs at once</b> when Detective proposes them (rolling back). Otherwise an owner or admin approves.</span></label>
          <p class="adm-note">High-risk repairs (taking an app offline) always need an owner or admin other than the proposer. On assets marked critical, every repair needs two of them and a written recovery plan.</p>
          ${bc.length ? `<div class="critlist"><b>Critical assets</b>${bc.map((x) => `<label class="pol"><input type="checkbox" data-crit="${esc(x.id)}" ${pol.criticalAssets.includes(x.id) ? "checked" : ""} ${a.canChange ? "" : "disabled"}><span>${esc(x.name)}</span></label>`).join("")}</div>` : ""}
          ${a.canChange ? "" : `<p class="faint small">Only an owner or admin can change the policy.</p>`}
        </div>
        <div class="pnl adm-block"><div class="ph"><h3>${ic("server", 16)} Propose a repair</h3></div>
          ${!bc.length ? `<p class="adm-note">Repairs work on apps hosted on Bash Cloud. Connect one from Bash Cloud with "Activate my free protection".</p>` : !write ? `<p class="adm-note">Your role can see repairs but not propose them.</p>` : `<form id="rForm" class="rform">
            <select name="asset" aria-label="App">${bc.map((x) => `<option value="${esc(x.id)}" data-prev="${esc(x.deployment?.previousCommit || "")}">${esc(x.name)}</option>`).join("")}</select>
            <select name="action" aria-label="Repair">${Object.entries(ACT).filter(([k]) => k !== "shield.set" && k !== "start").map(([k, v]) => `<option value="${k}">${esc(v.label)} (${v.risk} risk)</option>`).join("")}</select>
            <input name="commit" placeholder="Version (commit) to roll back to" hidden>
            <textarea name="reason" rows="2" maxlength="500" placeholder="Why is it needed?"></textarea>
            <button class="btn small" type="submit">Propose</button><div class="err" id="rErr" role="alert"></div></form>`}
        </div>
      </div>
      <div class="pnl adm-block"><div class="ph"><h3>${ic("radar", 16)} Repairs</h3></div>
        <div class="adm-table"><table><thead><tr><th>Repair</th><th>App</th><th>Risk</th><th>Status</th><th>Proposed by</th><th>When</th></tr></thead><tbody>
          ${l.remediations.map((r) => `<tr class="click" data-rid="${esc(r.id)}"><td><b>${esc(ACT[r.action].label)}</b>${r.params.commit ? `<div class="sub mono">${esc(String(r.params.commit).slice(0, 7))}</div>` : ""}</td><td>${esc(r.assetName)}</td><td><span class="sev ${RISK[r.risk]}">${r.risk}</span></td><td><span class="tag ${RSTAT[r.status][0]}">${RSTAT[r.status][1]}</span></td><td>${esc(r.proposedBy.email)}</td><td>${timeAgo(r.createdAt)}</td></tr>`).join("") || `<tr><td colspan="6">No repairs yet. Detective proposes them when an incident can be fixed this way, or propose one yourself.</td></tr>`}
        </tbody></table></div></div>`;
    const reload = () => healerView(el, ctx);
    el.querySelectorAll("[data-pol]").forEach((c) => { c.onchange = async () => {
      if (c.dataset.pol === "enabled" && !c.checked && !confirm("Stop every repair for this organisation?")) { c.checked = true; return; }
      try { await api("/api/v1/automation", { method: "PATCH", body: { [c.dataset.pol]: c.checked } }); } catch (ex) { alert(ex.message); }
      reload();
    }; });
    el.querySelectorAll("[data-crit]").forEach((c) => { c.onchange = async () => {
      const ids = [...el.querySelectorAll("[data-crit]")].filter((x) => x.checked).map((x) => x.dataset.crit);
      try { await api("/api/v1/automation", { method: "PATCH", body: { criticalAssets: ids } }); } catch (ex) { alert(ex.message); }
      reload();
    }; });
    const f = el.querySelector("#rForm");
    if (f) {
      const sync = () => { const rb = f.action.value === "rollback"; f.commit.hidden = !rb; if (rb && !f.commit.value) f.commit.value = f.asset.selectedOptions[0]?.dataset.prev || ""; };
      f.action.onchange = sync; f.asset.onchange = () => { f.commit.value = ""; sync(); }; sync();
      f.onsubmit = async (e) => {
        e.preventDefault();
        const err = el.querySelector("#rErr"); err.textContent = "";
        try {
          const r = (await api("/api/v1/remediations", { method: "POST", body: { assetId: f.asset.value, action: f.action.value, params: f.action.value === "rollback" ? { commit: f.commit.value.trim() } : {}, reason: f.reason.value } })).remediation;
          reload(); openRemediation(r.id, ctx, reload);
        } catch (ex) { err.textContent = ex.message; }
      };
    }
    el.querySelectorAll("[data-rid]").forEach((r) => { r.onclick = () => openRemediation(r.dataset.rid, ctx, reload); });
  }

  async function openRemediation(id, ctx, onChange) {
    let r, ACT;
    try { r = (await api(`/api/v1/remediations/${id}`)).remediation; ACT = (await api("/api/v1/automation")).actions; } catch (ex) { return alert(ex.message); }
    const write = ctx.perms.includes("assets.write");
    const canApprove = write && r.status === "proposed" && r.policy.approverRoles.includes(ctx.role);
    const hl = (x) => (x ? `<span class="tag ${x.ok ? "secure" : "exposed"}">${x.ok ? "Healthy" : "Not healthy"}</span> ${esc(x.detail)}` : "Not checked yet");
    const d = h.drawer(`<h2>${esc(ACT[r.action].label)}</h2>
      <div class="sub">${esc(r.assetName)}${r.params.commit ? ` · to version ${esc(String(r.params.commit).slice(0, 7))}` : ""} · repair ${esc(r.id.slice(0, 8))}</div>
      <div class="fmeta"><span class="sev ${r.risk}">${r.risk} risk</span><span class="tag ${RSTAT[r.status][0]}">${RSTAT[r.status][1]}</span><span class="faint">Proposed by ${esc(r.proposedBy.email)} ${timeAgo(r.createdAt)}</span></div>
      <p>${esc(r.reason)}</p><p class="faint small">${esc(ACT[r.action].explain)}</p>
      <h3 class="fh3">Policy decision</h3><p>${esc(r.policy.reasons.join(" "))}</p>
      <p class="faint small">Approvals: ${r.approvals.length} of ${r.policy.approvalsNeeded}${r.approvals.length ? `, by ${r.approvals.map((x) => esc(x.email)).join(", ")}` : ""}.</p>
      ${r.recoveryPlan ? `<h3 class="fh3">Recovery plan</h3><p>${esc(r.recoveryPlan)}</p>` : ""}
      ${r.validation ? `<h3 class="fh3">Checks before running</h3><ul class="ilist">${r.validation.checks.map((c) => `<li>${esc(c)}</li>`).join("")}</ul>` : ""}
      ${r.health ? `<h3 class="fh3">Health</h3><p>Before: ${hl(r.health.before)}</p><p>After: ${hl(r.health.after)}</p>` : ""}
      ${r.execution?.error ? `<div class="pnl verdict bad">${ic("alert", 18)}<div><b>${esc(r.execution.error)}</b> Nothing else was attempted.</div></div>` : ""}
      ${r.rollbackRef ? `<p><b>Undo:</b> ${esc(r.rollbackRef.note)}</p>` : ""}
      <div class="arow2">
        ${canApprove ? `${r.risk === "critical" && !r.recoveryPlan ? `<label class="lf">Recovery plan (what to do if this makes things worse)<textarea id="rPlan" rows="2" maxlength="2000"></textarea></label>` : ""}<button class="btn small" id="rOk" type="button">Approve</button><button class="ghost small" id="rNo" type="button">Reject</button>` : ""}
        ${write && ["proposed", "approved"].includes(r.status) && !canApprove ? `<button class="ghost small" id="rCancel" type="button">Cancel</button>` : ""}
        ${write && r.status === "succeeded" && r.rollbackRef ? `<button class="ghost small" id="rUndo" type="button">Propose the undo</button>` : ""}
      </div>
      <div class="err" id="rErr2" role="alert"></div>
      <h3 class="fh3">Timeline</h3><ol class="fhist">${r.timeline.map((e) => `<li><span class="when">${new Date(e.at).toLocaleString()}</span> <b>${esc(e.actorEmail || "Self-Healer")}</b>: ${esc(e.text)}</li>`).join("")}</ol>`);
    const err = d.querySelector("#rErr2");
    const act = async (path, body = {}) => {
      try { const x = (await api(`/api/v1/remediations/${id}/${path}`, { method: "POST", body })).remediation; d.close(); onChange(); setTimeout(() => openRemediation(x.id, ctx, onChange), 400); }
      catch (ex) { err.textContent = ex.message; }
    };
    const ok = d.querySelector("#rOk"); if (ok) ok.onclick = () => act("approve", { recoveryPlan: d.querySelector("#rPlan")?.value });
    const no = d.querySelector("#rNo"); if (no) no.onclick = () => act("reject", { reason: prompt("Why reject it?") || "" });
    const ca = d.querySelector("#rCancel"); if (ca) ca.onclick = () => act("cancel");
    const un = d.querySelector("#rUndo"); if (un) un.onclick = () => act("undo");
  }

  /* ---------------- Departments ---------------- */
  async function departmentsView(el, ctx) {
    el.innerHTML = `<div class="empty">Loading…</div>`;
    let d;
    try { d = await api("/api/v1/departments"); } catch (ex) { el.innerHTML = `<div class="empty">${esc(ex.message)}</div>`; return; }
    const boss = d.canManage, leadIn = new Set(d.you.lead);
    // Tree order: each department followed by the ones inside it.
    const ordered = [];
    const walk = (pid) => d.departments.filter((x) => x.parentId === pid || (pid === null && !d.departments.some((y) => y.id === x.parentId))).forEach((x) => { if (!ordered.includes(x)) { ordered.push(x); walk(x.id); } });
    walk(null);
    const parents = ordered.filter((x) => (boss || leadIn.has(x.id)) && x.depth < d.limits.depth - 1);
    const sevs = (f) => ["critical", "high"].filter((k) => f[k]).map((k) => `<span class="sev ${k}">${f[k]} ${k}</span>`).join(" ") || `<span class="faint">None serious</span>`;
    el.innerHTML = `
      <div class="pg-head"><div><h2>Departments</h2><p class="muted">Divide ${esc(ctx.org.name)} into departments and give each its own lead. A lead adds people, invites new ones and moves assets within their departments without being an admin. Anyone you limit to their departments sees only those assets, with their findings, incidents and repairs.</p></div></div>
      ${d.you.scoped ? `<div class="pnl note-pnl">${ic("key", 16)}<div>You are limited to your departments. Organisation-wide pages (Trust Ledger, compliance, integrations) are for people with access to the whole organisation.</div></div>` : ""}
      ${ctx.org.kind === "personal" ? `<div class="pnl note-pnl">${ic("key", 16)}<div>Departments are for team organisations. Create one on the Organisation page.</div></div>` : boss || parents.length ? `<form id="dForm" class="pnl dform"><b>New department</b>
          <input name="name" maxlength="60" placeholder="Retail banking" aria-label="Name" required>
          <select name="parent" aria-label="Inside">${boss ? `<option value="">At the top</option>` : ""}${parents.map((x) => `<option value="${esc(x.id)}">Inside ${esc(x.name)}</option>`).join("")}</select>
          <button class="btn small" type="submit">Create</button><div class="err" id="dErr" role="alert"></div></form>` : ""}
      <div class="pnl adm-block"><div class="adm-table"><table><thead><tr><th>Department</th><th>Leads</th><th>People</th><th>Assets</th><th>Open findings</th><th>Active incidents</th></tr></thead><tbody>
        ${ordered.map((x) => `<tr class="click" data-did="${esc(x.id)}"><td><div class="dname" style="--depth:${x.depth}">${x.depth ? `<span class="dbranch" aria-hidden="true"></span>` : ""}<b>${esc(x.name)}</b>${leadIn.has(x.id) ? ` <span class="tag secure">You lead</span>` : ""}</div></td>
          <td>${x.members.filter((m) => m.lead).map((m) => esc(m.name || m.email)).join(", ") || `<span class="faint">None</span>`}</td><td>${x.members.length}</td><td>${x.assets}</td><td>${sevs(x.openFindings)}</td><td>${x.activeIncidents}</td></tr>`).join("") || `<tr><td colspan="6">${boss ? "No departments yet. Create the first one above, for example Retail, Treasury or IT." : "You are not in any department yet. Ask an owner or admin."}</td></tr>`}
      </tbody></table></div><p class="adm-note">Counts include the departments inside each one.</p></div>
      ${boss && d.unassigned.length ? `<div class="pnl adm-block"><div class="ph"><h3>${ic("assets", 16)} Assets in no department</h3></div>
        <div class="adm-table"><table><tbody>${d.unassigned.map((a) => `<tr data-aid="${esc(a.id)}"><td><b>${esc(a.name)}</b></td><td><select data-move aria-label="Department"><option value="">No department</option>${ordered.map((x) => `<option value="${esc(x.id)}">${"· ".repeat(x.depth)}${esc(x.name)}</option>`).join("")}</select></td></tr>`).join("")}</tbody></table></div>
        <p class="adm-note">Members limited to departments do not see these.</p></div>` : ""}`;
    const reload = () => departmentsView(el, ctx);
    const f = el.querySelector("#dForm");
    if (f) f.onsubmit = async (e) => {
      e.preventDefault();
      try { await api("/api/v1/departments", { method: "POST", body: { name: f.name.value, parentId: f.parent.value || null } }); reload(); }
      catch (ex) { el.querySelector("#dErr").textContent = ex.message; }
    };
    el.querySelectorAll("[data-move]").forEach((sel) => { sel.onchange = async () => {
      try { await api("/api/v1/departments/assign", { method: "POST", body: { assetId: sel.closest("tr").dataset.aid, departmentId: sel.value || null } }); } catch (ex) { alert(ex.message); }
      reload();
    }; });
    el.querySelectorAll("[data-did]").forEach((r) => { r.onclick = () => openDepartment(d, ordered, d.departments.find((x) => x.id === r.dataset.did), reload); });
  }

  function openDepartment(d, ordered, x, onChange) {
    const boss = d.canManage, leads = new Set(d.you.lead), below = new Set(d.you.leadBelow);
    const runs = boss || leads.has(x.id), above = boss || below.has(x.id);
    const others = d.members.filter((m) => !x.members.some((y) => y.userId === m.userId));
    const targets = ordered.filter((y) => y.id !== x.id && (boss || leads.has(y.id)));
    const dr = h.drawer(`<h2>${esc(x.name)}</h2>
      <div class="sub">${x.parentId ? `Inside ${esc(d.departments.find((y) => y.id === x.parentId)?.name || "another department")}` : "Top level"} · ${x.assets} assets including the departments inside it</div>
      <h3 class="fh3">People</h3>
      <ul class="dpeople">${x.members.map((m) => `<li data-uid="${esc(m.userId)}"><div><b>${esc(m.name || m.email)}</b> <span class="faint small">${esc(m.email)} · ${esc(cap(m.role))}${m.scoped ? " · limited to departments" : ""}</span></div>
        <div>${m.lead ? `<span class="tag secure">Lead</span>` : ""}${above && !m.lead && ["owner", "admin", "security"].includes(m.role) ? `<button class="linkbtn" data-lead type="button">Make lead</button>` : ""}${(runs && (!m.lead || above)) ? `<button class="linkbtn" data-out type="button">Remove</button>` : ""}</div></li>`).join("") || `<li class="faint">Nobody yet.</li>`}</ul>
      ${runs && others.length ? `<div class="arow2"><select id="dAdd" aria-label="Member">${others.map((m) => `<option value="${esc(m.userId)}">${esc(m.name || m.email)} (${esc(cap(m.role))})</option>`).join("")}</select><button class="ghost small" id="dAddBtn" type="button">Add to ${esc(x.name)}</button></div>` : ""}
      ${runs ? `<h3 class="fh3">Invite someone new into ${esc(x.name)}</h3>
        <p class="faint small">They will see only this department and the ones inside it.</p>
        <div class="arow2"><input id="dInvEmail" type="email" placeholder="name@company.com" aria-label="Email"><select id="dInvRole" aria-label="Role"><option value="viewer">Viewer</option><option value="auditor">Auditor</option><option value="security">Security</option></select><button class="ghost small" id="dInvBtn" type="button">Invite</button></div>` : ""}
      <h3 class="fh3">Assets here</h3>
      <ul class="dpeople">${x.directAssets.map((a) => `<li data-aid="${esc(a.id)}"><div><b>${esc(a.name)}</b></div>${runs && targets.length ? `<select data-mv aria-label="Move to"><option value="">Move to…</option>${targets.map((y) => `<option value="${esc(y.id)}">${"· ".repeat(y.depth)}${esc(y.name)}</option>`).join("")}${boss ? `<option value="__none">No department</option>` : ""}</select>` : ""}</li>`).join("") || `<li class="faint">No assets directly in this department.</li>`}</ul>
      ${above ? `<div class="arow2"><button class="ghost small" id="dRename" type="button">Rename</button>${boss ? `<button class="ghost small danger-text" id="dDelete" type="button">Delete department</button>` : ""}</div>` : ""}
      <div class="err" id="dErr2" role="alert"></div>`);
    const err = dr.querySelector("#dErr2");
    const go = async (fn) => { try { const r = await fn(); dr.close(); onChange(); if (r?.note) setTimeout(() => alert(r.note), 50); } catch (ex) { err.textContent = ex.message; } };
    const on = (sel, fn) => { const b = dr.querySelector(sel); if (b) b.onclick = fn; };
    on("#dAddBtn", () => go(() => api(`/api/v1/departments/${x.id}/members`, { method: "POST", body: { userId: dr.querySelector("#dAdd").value } })));
    on("#dInvBtn", () => go(() => api(`/api/v1/departments/${x.id}/invites`, { method: "POST", body: { email: dr.querySelector("#dInvEmail").value.trim(), role: dr.querySelector("#dInvRole").value } })));
    on("#dRename", () => { const n = prompt("New name", x.name); if (n) go(() => api(`/api/v1/departments/${x.id}`, { method: "PATCH", body: { name: n } })); });
    on("#dDelete", () => { if (confirm(`Delete ${x.name}? Its assets move to ${x.parentId ? "the department above" : "no department"}.`)) go(() => api(`/api/v1/departments/${x.id}`, { method: "DELETE" })); });
    dr.querySelectorAll("[data-lead]").forEach((b) => { b.onclick = () => go(() => api(`/api/v1/departments/${x.id}/members`, { method: "POST", body: { userId: b.closest("li").dataset.uid, lead: true } })); });
    dr.querySelectorAll("[data-out]").forEach((b) => { b.onclick = () => go(() => api(`/api/v1/departments/${x.id}/members/${b.closest("li").dataset.uid}`, { method: "DELETE" })); });
    dr.querySelectorAll("[data-mv]").forEach((s) => { s.onchange = () => { if (s.value) go(() => api("/api/v1/departments/assign", { method: "POST", body: { assetId: s.closest("li").dataset.aid, departmentId: s.value === "__none" ? null : s.value } })); }; });
  }

  /* ---------------- Compliance evidence ---------------- */
  const CSTAT = { met: "secure", partly: "at_risk", gap: "exposed", attestation_needed: "at_risk", not_applicable: "new" };
  const ESTAT = { pass: ["secure", "Pass"], partial: ["at_risk", "Partly"], fail: ["exposed", "Fail"], no_data: ["new", "No data"] };
  async function complianceView(el, ctx, fw = "iso27001") {
    el.innerHTML = `<div class="empty">Loading…</div>`;
    let d;
    try { d = await api(`/api/v1/compliance?framework=${fw}`); } catch (ex) { el.innerHTML = `<div class="empty">${esc(ex.message)}</div>`; return; }
    const F = d.frameworks[fw], S = d.summary, T = d.statusText;
    const tile = (n, label, cls = "") => `<div class="ftile ${cls}"><div class="n">${n}</div><div class="l">${label}</div></div>`;
    const prev = d.history[1];
    el.innerHTML = `
      <div class="pg-head"><div><h2>Compliance evidence</h2><p class="muted">Controls from four frameworks, each linked to what Lucent Shield's own records show: two-step login, roles, assessments, monitoring, findings and how fast they are fixed, incidents, repairs and the Trust Ledger. Some controls also need a statement from your organisation.</p></div>
        <div class="pg-act">${d.canExport ? `<a class="ghost small" href="/api/v1/compliance/export?framework=${fw}&format=md" download>Export (Markdown)</a><a class="ghost small" href="/api/v1/compliance/export?framework=${fw}&format=json" download>Export (JSON)</a>` : ""}</div></div>
      <div class="ctabs" role="tablist">${Object.entries(d.frameworks).map(([k, v]) => `<button type="button" role="tab" aria-selected="${k === fw}" class="${k === fw ? "on" : ""}" data-fw="${k}">${esc(v.name)}</button>`).join("")}</div>
      <div class="pnl note-pnl">${ic("key", 16)}<div><b>${esc(F.name)} ${esc(F.version)}.</b> ${esc(F.note)} ${esc(d.disclaimer)}</div></div>
      <div class="ftiles">
        ${tile(S.met, T.met, S.met ? "ok" : "")}${tile(S.partly, T.partly)}${tile(S.gap, "Gaps", S.gap ? "bad" : "ok")}${tile(S.attestation_needed, T.attestation_needed)}
      </div>
      ${prev ? `<p class="faint small">On ${new Date(prev.at).toLocaleDateString()}: ${prev.summary.met} supported, ${prev.summary.gap} gaps.</p>` : ""}
      <div class="pnl adm-block"><div class="adm-table"><table><thead><tr><th>Control</th><th>What it asks</th><th>Status</th></tr></thead><tbody>
        ${d.controls.map((c) => `<tr class="click" data-cid="${esc(c.id)}"><td class="cref"><b class="mono">${esc(c.ref)}</b><div class="sub">${esc(c.title)}</div></td><td>${esc(c.plain)}</td><td><span class="tag ${CSTAT[c.status]}">${esc(T[c.status])}</span>${c.attestationState?.expired ? `<div class="sub">Statement expired</div>` : ""}</td></tr>`).join("")}
      </tbody></table></div></div>`;
    el.querySelectorAll("[data-fw]").forEach((b) => { b.onclick = () => complianceView(el, ctx, b.dataset.fw); });
    el.querySelectorAll("[data-cid]").forEach((r) => { r.onclick = () => openControl(d.controls.find((c) => c.id === r.dataset.cid), d, () => complianceView(el, ctx, fw)); });
  }

  function openControl(c, d, onChange) {
    const st = c.attestationState, na = c.notApplicable;
    const dr = h.drawer(`<h2>${esc(c.ref)} ${esc(c.title)}</h2>
      <div class="sub">${esc(d.frameworks[c.framework].name)} ${esc(d.frameworks[c.framework].version)}</div>
      <div class="fmeta"><span class="tag ${CSTAT[c.status]}">${esc(d.statusText[c.status])}</span></div>
      <p>${esc(c.plain)}</p>
      <h3 class="fh3">Evidence from Lucent Shield</h3>
      <ul class="evlist">${c.evidence.map((e) => `<li><span class="tag ${ESTAT[e.status][0]}">${ESTAT[e.status][1]}</span><div><b>${esc(e.title)}</b><div class="faint small">${esc(e.detail)}</div></div></li>`).join("")}</ul>
      ${c.attestation ? `<h3 class="fh3">Statement from your organisation</h3>
        <p class="faint small">Lucent Shield cannot see this. An owner or admin states it, and it must be renewed every ${c.attestation.validDays} days.</p>
        <blockquote class="cq">${esc(c.attestation.prompt)}</blockquote>
        ${st ? `<p>${st.expired ? `<span class="tag exposed">Expired</span>` : `<span class="tag secure">Stated</span>`} by ${esc(st.by)} on ${new Date(st.at).toLocaleDateString()}, ${st.expired ? "expired" : "valid until"} ${new Date(st.expiresAt).toLocaleDateString()}: “${esc(st.statement)}”</p>` : `<p class="faint">Not stated yet.</p>`}
        ${d.canDecide ? `<label class="lf">What was done, and where the record is kept<textarea id="cAtt" rows="3" maxlength="2000" placeholder="For example: access review on 2 November by the CTO; two former contractors removed; notes in our shared drive."></textarea></label><div class="arow2"><button class="btn small" id="cAttOk" type="button">${st ? "Renew the statement" : "Make the statement"}</button>${st ? `<button class="ghost small" id="cAttW" type="button">Withdraw</button>` : ""}</div>` : ""}` : ""}
      <h3 class="fh3">Not applicable?</h3>
      ${na ? `<p>Marked not applicable by ${esc(na.by)} on ${new Date(na.at).toLocaleDateString()}: “${esc(na.reason)}”</p>${d.canDecide ? `<button class="ghost small" id="cNaW" type="button">Make it applicable again</button>` : ""}`
        : d.canDecide ? `<label class="lf">Reason it does not apply to your organisation<textarea id="cNa" rows="2" maxlength="2000"></textarea></label><button class="ghost small" id="cNaOk" type="button">Mark not applicable</button>` : `<p class="faint small">Only an owner or admin can decide this.</p>`}
      <div class="err" id="cErr" role="alert"></div>`);
    const err = dr.querySelector("#cErr");
    const send = async (method, kind, text) => {
      try { await api("/api/v1/compliance/statements", { method, body: { controlId: c.id, kind, text } }); dr.close(); onChange(); }
      catch (ex) { err.textContent = ex.message; }
    };
    const on = (id, fn) => { const b = dr.querySelector(id); if (b) b.onclick = fn; };
    on("#cAttOk", () => send("POST", "attestation", dr.querySelector("#cAtt").value));
    on("#cAttW", () => send("DELETE", "attestation"));
    on("#cNaOk", () => send("POST", "not_applicable", dr.querySelector("#cNa").value));
    on("#cNaW", () => send("DELETE", "not_applicable"));
  }

  return { orgView, ledgerView, integrationsView, invitesBanner, wireInvites, sso, protectView, findingsView, openFinding, incidentsView, healerView, openRemediation, complianceView, departmentsView, openIncident };
};
