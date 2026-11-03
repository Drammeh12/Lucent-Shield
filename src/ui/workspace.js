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
      <div class="pnl adm-block"><div class="ph"><h3>${ic("key", 16)} Members</h3></div>
        <div class="adm-table"><table><thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Two-step</th><th>Since</th><th></th></tr></thead><tbody>
        ${d.members.map((m) => `<tr data-uid="${esc(m.userId)}"><td><b>${esc(m.name)}</b>${m.userId === d.you ? ` <span class="tag secure">You</span>` : ""}</td><td>${esc(m.email)}</td>
          <td>${manage && m.userId !== d.you && (m.role !== "owner" || ctx.role === "owner") ? `<select data-role>${d.assignable.map((r) => `<option value="${r}" ${r === m.role ? "selected" : ""}>${cap(r)}</option>`).join("")}</select>` : esc(cap(m.role))}</td>
          <td>${m.twoStep ? "On" : "Not yet"}</td><td>${new Date(m.since).toLocaleDateString()}</td>
          <td>${(manage && m.userId !== d.you && (m.role !== "owner" || ctx.role === "owner")) || (m.userId === d.you && !personal && !soleOwner) ? `<button class="ghost small" data-remove type="button">${m.userId === d.you ? "Leave" : "Remove"}</button>` : ""}</td></tr>`).join("")}
        </tbody></table></div></div>
      ${manage && !personal ? `<div class="pnl adm-block"><div class="ph"><h3>${ic("globe", 16)} Invite someone</h3></div>
        <form id="invForm" class="invform"><input name="email" type="email" placeholder="name@company.com" required aria-label="Email">
          <select name="role" aria-label="Role">${d.assignable.map((r) => `<option value="${r}" ${r === "viewer" ? "selected" : ""}>${cap(r)}</option>`).join("")}</select>
          <button class="btn small" type="submit">Invite</button></form>
        <div class="err" id="invErr" role="alert"></div>
        <p class="adm-note">They see the invitation the next time they log in with that email. ${Object.entries(ROLE_TEXT).filter(([r]) => d.assignable.includes(r)).map(([r, t]) => `<b>${cap(r)}</b>: ${esc(t)}.`).join(" ")}</p>
        ${d.invites.length ? `<div class="adm-table"><table><thead><tr><th>Waiting for</th><th>Role</th><th>Sent</th><th></th></tr></thead><tbody>${d.invites.map((i) => `<tr data-inv="${esc(i.id)}"><td>${esc(i.email)}</td><td>${esc(cap(i.role))}</td><td>${timeAgo(i.createdAt)}</td><td><button class="ghost small" data-cancel type="button">Cancel</button></td></tr>`).join("")}</tbody></table></div>` : ""}
      </div>` : ""}
      ${ctx.perms.includes("org.delete") && !personal ? `<div class="set danger"><div class="ts-head"><div><h3>Delete this organisation</h3><p>Deletes its assets, results, alerts and memberships. The Trust Ledger keeps its record of what happened.</p></div></div><button class="btn danger-btn" id="orgDel" type="button">Delete organisation</button></div>` : ""}`;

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
    el.querySelectorAll("[data-remove]").forEach((b) => { b.onclick = async () => {
      const uid = b.closest("tr").dataset.uid;
      const self = uid === d.you;
      const ok = await confirmBox({ title: self ? "Leave the organisation" : "Remove member", body: `<p>${self ? "You will lose access to its assets and reports." : "They will lose access straight away."}</p>`, go: self ? "Leave" : "Remove" });
      if (!ok) return;
      try { await api(`/api/orgs/current/members/${uid}`, { method: "DELETE" }); } catch (ex) { return alert(ex.message); }
      self ? h.reloadAll("dashboard") : reload();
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
      try { await api("/api/orgs/current", { method: "DELETE", body: { confirm: h.lastInput() } }); h.reloadAll("dashboard"); } catch (ex) { alert(ex.message); }
    };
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
      h.reloadAll(b.dataset.ans === "accept" ? "dashboard" : null);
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
  async function integrationsView(el) {
    el.innerHTML = `<div class="empty">Loading…</div>`;
    let d;
    try { d = await api("/api/v1/integrations"); } catch (ex) { el.innerHTML = `<div class="empty">${esc(ex.message)}</div>`; return; }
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
      <div class="intg-grid">${d.others.map((o) => `<div class="pnl intg"><div class="ph"><h3>${esc(o.name)}</h3>${tag(o.state)}</div><p>${esc(o.how)}</p></div>`).join("")}</div>`;
  }

  /* ---------------- Bash Cloud sign-on and "protect your application" ---------------- */
  /** Called on /sso/bashcloud#t=…: hands the signed message to the server, never keeps it in the address. */
  async function sso(token) {
    history.replaceState(null, "", "/");
    root.innerHTML = `<div class="login"><div class="box"><div class="shieldwrap"><div class="glow"></div><div class="ring"></div><img src="/logo.png" alt=""></div><h1>Signing you in from Bash Cloud…</h1></div></div>`;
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
      <p>Lucent Shield will register this app, assess it from the outside, and keep monitoring it. Apps you deploy on Bash Cloud later are connected and assessed the same way. Bash Cloud vouches that you own it, so there is nothing to verify.</p>
      <label class="agree"><input type="checkbox" id="pAgree"><span>I own this application and permit Lucent Shield to assess it, and the apps I deploy on Bash Cloud from now on, using read-only checks. This permission is recorded.</span></label>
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

  return { orgView, ledgerView, integrationsView, invitesBanner, wireInvites, sso, protectView };
};
