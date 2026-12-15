"use strict";
(() => {
  const root = document.getElementById("root");
  // A site with no favicon falls back to the globe glyph. Error events do not
  // bubble, so listen in the capture phase (inline onerror is blocked by our CSP).
  document.addEventListener("error", (e) => { if (e.target instanceof HTMLImageElement && e.target.classList.contains("fav")) e.target.remove(); }, true);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  function timeAgo(iso) {
    if (!iso) return "never";
    const s = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 60) return "just now";
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  }
  async function api(path, opts = {}) {
    const res = await fetch(path, { method: opts.method || "GET", headers: opts.body ? { "content-type": "application/json" } : {}, body: opts.body ? JSON.stringify(opts.body) : undefined });
    let data = {}; try { data = await res.json(); } catch {}
    if (res.status === 403 && data.code === "2fa_required" && !String(path).startsWith("/api/account/2fa/")) { setTimeout(() => boot(), 0); }
    if (!res.ok) { const e = new Error(data.error || `Error ${res.status}`); e.code = data.code; e.data = data; throw e; }
    return data;
  }

  const STATE_LABEL = { new: "Not scanned", scanning: "Scanning…", secure: "No issues", at_risk: "Needs attention", exposed: "Exposed" };
  const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
  const KIND_LABEL = { repo: "White box", web: "Black box", artifact: "Forensics", cloud: "Cloud account", host: "Server (agent)" };

  const ICON = {
    info: `<circle cx="11" cy="11" r="8.5"/><path d="M11 10v5.5M11 6.8v.2"/>`,
    home: `<path d="M3 10.5 11 4l8 6.5V19a1 1 0 0 1-1 1h-4v-5H8v5H4a1 1 0 0 1-1-1z"/>`,
    assets: `<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="12" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="12" width="7" height="7" rx="1.5"/><rect x="12" y="12" width="7" height="7" rx="1.5"/>`,
    scans: `<circle cx="11" cy="11" r="3"/><path d="M11 2v3M11 17v3M2 11h3M17 11h3"/>`,
    reports: `<path d="M6 2h7l5 5v13a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1z"/><path d="M13 2v5h5M8 12h6M8 16h6"/>`,
    gear: `<circle cx="11" cy="11" r="3"/><path d="M11 1.5v3M11 17.5v3M1.5 11h3M17.5 11h3M4 4l2 2M16 16l2 2M18 4l-2 2M6 16l-2 2"/>`,
    globe: `<circle cx="11" cy="11" r="9"/><path d="M2 11h18M11 2c3 3 3 15 0 18M11 2c-3 3-3 15 0 18"/>`,
    shield: `<path d="M11 2 3 5v6c0 5.3 3.4 9.2 8 10 4.6-.8 8-4.7 8-10V5z"/>`,
    alert: `<circle cx="11" cy="11" r="9"/><path d="M11 6v6M11 15.5v.5"/>`,
    radar: `<circle cx="11" cy="11" r="9"/><circle cx="11" cy="11" r="4"/><path d="M11 11 17 5"/>`,
    bell: `<path d="M6 9a5 5 0 0 1 10 0c0 5 2 6 2 6H4s2-1 2-6zM9 19a2 2 0 0 0 4 0"/>`,
    chev: `<path d="M8 5l6 6-6 6"/>`,
    code: `<path d="M8 7l-4 4 4 4M14 7l4 4-4 4"/>`,
    mask: `<path d="M3 7c4-2 12-2 16 0 0 6-3 9-8 9S3 13 3 7z"/><circle cx="8" cy="10" r="1.2"/><circle cx="14" cy="10" r="1.2"/>`,
    finger: `<path d="M7 11a4 4 0 0 1 8 0v3M9 11v4M13 11v5M5 12v2M17 12v2"/>`,
    db: `<ellipse cx="11" cy="5" rx="7" ry="2.6"/><path d="M4 5v12c0 1.4 3.1 2.6 7 2.6s7-1.2 7-2.6V5"/><path d="M4 11c0 1.4 3.1 2.6 7 2.6s7-1.2 7-2.6"/>`,
    server: `<rect x="3" y="4" width="16" height="6" rx="1.5"/><rect x="3" y="12" width="16" height="6" rx="1.5"/><path d="M6.5 7h.01M6.5 15h.01"/>`,
    check: `<rect x="3" y="3" width="16" height="16" rx="3"/><path d="M7 11.5l3 3 5-6"/>`,
    search: `<circle cx="10" cy="10" r="6.5"/><path d="M15 15l5 5"/>`,
    tree: `<rect x="8" y="2" width="6" height="5" rx="1"/><rect x="2" y="15" width="6" height="5" rx="1"/><rect x="14" y="15" width="6" height="5" rx="1"/><path d="M11 7v4M5 15v-4h12v4"/>`,
    key: `<circle cx="7.5" cy="14.5" r="4"/><path d="M10.5 11.5 19 3M15 7l3 3M17 5l2 2"/>`,
  };
  const ic = (n, w = 18) => `<svg width="${w}" height="${w}" viewBox="0 0 22 22" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${ICON[n] || ""}</svg>`;

  function lockSvg(cls) {
    return `<svg class="${cls}" viewBox="0 0 120 140" aria-hidden="true">
      <ellipse class="glow" cx="60" cy="94" rx="54" ry="42"/>
      <path class="shackle" d="M38 58 V42 a22 22 0 0 1 44 0 V58"/>
      <rect class="body" x="26" y="58" width="68" height="62" rx="14"/>
      <circle class="keyhole" cx="60" cy="86" r="7"/><rect class="stem" x="57" y="88" width="6" height="16" rx="3"/>
    </svg>`;
  }

  let ASSETS = [], ALERTS = [], UNREAD = 0, TOTAL_SCANS = 0, VIEW = "overview", polling = null, SEQ = false, ADMIN = false, ME = null, EVENTS = [], FOCUS = null, SCAN_KIND = "web", SHOW_TOUR = false, SHIELDED = false, PLAN = null;
  // The organisation being worked in, the person's role there and what it allows.
  let ORG = null, ROLE = null, PERMS = [], ORGS = [], INVITES = [], DEPTS = null, APP_VERSION = "", BADGES = { findings: 0, incidents: 0 };
  const can = (p) => PERMS.includes(p);

  // The target icon that flows through the padlock. Web assets show the site's
  // real favicon (fetched server-side); repos and artifacts show a glyph.
  function flowIcon(asset) {
    const glyph = asset?.kind === "repo" ? ic("code", 18) : asset?.kind === "artifact" ? ic("finger", 18) : ic("globe", 18);
    const img = asset?.kind === "web" ? `<img class="fav" src="/api/favicon?u=${encodeURIComponent(asset.target)}" alt="">` : "";
    return `<div class="flow"><span class="glyph">${glyph}</span>${img}</div>`;
  }
  // Which asset the big padlock represents right now.
  function focusAsset() {
    return ASSETS.find((a) => a.id === FOCUS) || ASSETS.find((a) => a.shield === "scanning") || ASSETS[0] || null;
  }

  // ---------- shell ----------
  function shell() {
    const nav = [["overview", "home", "Overview"], ["dashboard", "scans", "Scan"], ["assets", "assets", "Assets"], ["findings", "alert", "Findings"], ["incidents", "radar", "Incidents"], ["remediation", "server", "Remediation"], ["compliance", "check", "Compliance"], ["reports", "reports", "Activity"], ["org", "key", "Organisation"], ["departments", "tree", "Departments"], ["ledger", "shield", "Trust Ledger"], ["integrations", "server", "Integrations"], ["settings", "gear", "Settings"]];
    // People limited to their departments do not get the organisation-wide pages.
    if (DEPTS?.limited) for (const v of ["ledger", "compliance", "integrations"]) nav.splice(nav.findIndex((n) => n[0] === v), 1);
    if (ADMIN) nav.push(["admin", "key", "Admin"]);
    root.innerHTML = `<div class="app">
      <aside class="side">
        <div class="logo"><img src="/logo.png" alt=""><div class="wm"><b>LUCENT</b><span>SHIELD</span></div></div>
        <nav class="nav">${nav.map(([v, i, l]) => `<a data-view="${v}" class="${VIEW === v ? "on" : ""}" href="#" ${VIEW === v ? 'aria-current="page"' : ""}><span class="ic">${ic(i)}</span>${l}${BADGES[v] ? `<span class="navbadge" title="${v === "findings" ? "Open critical and high findings" : v === "admin" ? "Ownership requests waiting for you" : "Active incidents"}">${BADGES[v] > 99 ? "99+" : BADGES[v]}</span>` : ""}</a>`).join("")}<a class="navout" href="/about" target="_blank" rel="noopener"><span class="ic">${ic("info")}</span>About Lucent Shield</a></nav>
        ${O.planCard(PLAN, daysLeft)}
        <div class="foot"><img src="/logo.png" alt="">Lucent Shield${APP_VERSION ? ` v${esc(APP_VERSION)}` : ""}</div>
      </aside>
      <main class="main">
        <div class="topbar">
          ${ORGS.length ? `<label class="orgpick">${ic("key", 14)}<select id="orgPick" aria-label="Organisation">${ORGS.map((o) => `<option value="${esc(o.id)}" ${o.id === ORG?.id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select></label>` : ""}
          ${O.searchBox()}
          <div class="sp"></div>
          <button type="button" class="planchip" id="planChip" hidden></button>
          ${watchBtn("watchTop")}
          <button class="iconbtn" id="bell">${ic("bell")}<span class="badge" id="bellBadge" hidden>0</span></button>
          <div class="user"><span class="av">${esc(initials(ME?.name || ME?.email))}</span><b>${esc(ME?.name || "")}</b>${ROLE ? `<span class="tag ${ROLE === "owner" || ROLE === "admin" ? "secure" : "new"}">${esc(ROLE.charAt(0).toUpperCase() + ROLE.slice(1))}</span>` : ""}${ADMIN ? `<span class="tag secure">Platform admin</span>` : ""}</div>
        </div>
        <div class="content" id="view"></div>
        <div class="content"><div class="appfoot">
          <span>Created by Bash Lucent</span>${SHIELDED ? `<span class="selfshield">${ic("shield", 14)} Shielded by Lucent Shield on Bash Cloud</span>` : ""}<span class="sp"></span>
          <a href="/about" target="_blank">About</a><a href="/trust" target="_blank">Security and Trust</a><a href="/terms" target="_blank">Terms</a><a href="/privacy" target="_blank">Privacy</a>
          <span>© 2026 Bash Lucent</span>
        </div></div>
      </main>
    </div>`;
    root.querySelector(".nav").onclick = (e) => { const a = e.target.closest("a"); if (a) { e.preventDefault(); go(a.dataset.view); } };
    O.wireSearch();
    const sp = document.getElementById("sidePlans"); if (sp) sp.onclick = openPlans;
    document.getElementById("bell").onclick = openAlerts;
    document.getElementById("watchTop").onclick = watchGuide;
    document.getElementById("planChip").onclick = openPlans;
    const op = document.getElementById("orgPick");
    if (op) op.onchange = async () => { try { await api("/api/orgs/switch", { method: "POST", body: { orgId: op.value } }); } catch {} reloadAll("overview"); };
    setBell(UNREAD); setPlanChip();
  }

  function initials(n) { const p = String(n || "?").trim().split(/[\s@.]+/).filter(Boolean); return ((p[0]?.[0] || "?") + (p[1]?.[0] || "")).toUpperCase(); }

  /** The guided video. Opens wherever a "How it works" button is pressed. */
  function watchGuide() { if (window.LucentTour) window.LucentTour.open(); }
  const watchBtn = (id, label = "How it works") => `<button type="button" class="watch-btn" id="${id}"><span class="pl">▶</span>${label}</button>`;

  // ---------- plans ----------
  const naira = (n) => "₦" + Number(n).toLocaleString("en-NG");
  const dollars = (n) => "$" + (Number.isInteger(n) ? n : Number(n).toFixed(2));
  const daysLeft = (iso) => Math.max(0, Math.ceil((Date.parse(iso) - Date.now()) / 86_400_000));
  function setPlan(p) { if (p) { PLAN = p; setPlanChip(); } }
  /** One line about the organisation's plan, for the top bar and Settings. */
  function planLine(p = PLAN) {
    if (!p) return "";
    if (p.code === "admin") return p.name;
    const left = p.scanLimit === null ? "no scan limit" : `${Math.max(0, p.scanLimit - p.scansUsed)} of ${p.scanLimit} scans left`;
    if (p.code === "trial") return `${p.name}: ${daysLeft(p.endsAt)} ${daysLeft(p.endsAt) === 1 ? "day" : "days"} left, ${left}`;
    if (p.code === "community") return `Community: ${left} this month`;
    return `${p.name}: ${left} this month`;
  }
  function setPlanChip() {
    const c = document.getElementById("planChip"); if (!c) return;
    c.hidden = !PLAN || PLAN.code === "admin";
    if (!PLAN) return;
    c.className = `planchip ${PLAN.code}${PLAN.code === "trial" && daysLeft(PLAN.endsAt) <= 3 ? " ending" : ""}`;
    c.innerHTML = PLAN.code === "trial" ? `${ic("shield", 14)} ${daysLeft(PLAN.endsAt)} ${daysLeft(PLAN.endsAt) === 1 ? "day" : "days"} of trial left`
      : PLAN.code === "community" ? `Community · ${Math.max(0, PLAN.scanLimit - PLAN.scansUsed)} scans left` : `${esc(PLAN.name)}`;
  }
  /** Plans: every price comes from the server, already worked out for this organisation. */
  function openPlans() {
    const p = PLAN; if (!p) return;
    let cycle = "monthly";
    const priced = p.editions.filter((e) => e.monthly);
    const custom = p.editions.filter((e) => !e.monthly);
    const card = (e) => {
      const q = e[cycle];
      const current = p.code === e.code;
      const lim = (n, one, many) => (n === null ? `Unlimited ${many}` : `${n.toLocaleString()} ${n === 1 ? one : many}`);
      return `<div class="plan ${current ? "cur" : ""}"><div class="pn"><b>${esc(e.name)}</b>${current ? `<span class="tag secure">Your plan</span>` : ""}</div>
        <div class="pp"><span class="big">${naira(q.ngn)}</span><span class="per">${cycle === "annual" ? "a year" : "a month"}</span>${q.discount ? `<s>${naira(q.listNgn)}</s>` : ""}</div>
        ${!BILL || !BILL.online || BILL.currencies.includes("USD") ? `<div class="pu">or ${dollars(q.usd)}${q.discount ? ` <s>${dollars(q.listUsd)}</s>` : ""}</div>` : ""}
        <p>${esc(e.blurb)}</p>
        <ul><li>${lim(e.scans, "scan", "scans")} a month</li><li>Monitor ${lim(e.monitored, "asset", "assets")}, with alerts</li><li>${lim(e.members, "person", "people")} in the organisation</li>${e.features.map((f) => `<li>${esc(f)}</li>`).join("")}</ul>
        <button class="btn" data-choose="${e.code}" type="button">${current ? "Renew" : "Choose " + esc(e.name)}</button></div>`;
    };
    const trialBox = p.code === "trial"
      ? `<div class="bcoffer on">${ic("shield", 20)}<div><b>${esc(p.name)}: ${daysLeft(p.endsAt)} ${daysLeft(p.endsAt) === 1 ? "day" : "days"} left</b><p>Ends ${new Date(p.endsAt).toLocaleDateString()}. After it, your organisation moves to Community (${p.community.scans} scans a month, no monitoring). Nothing is deleted: findings, reports and the Trust Ledger stay yours.</p></div></div>`
      : p.code === "community" ? `<div class="bcoffer">${ic("shield", 20)}<div><b>You are on Community</b><p>${p.community.scans} scans a month, without monitoring. Your findings, reports and Trust Ledger are all still here. Choose a plan to scan more and keep watch.</p></div></div>` : "";
    const bc = p.bashCloud
      ? `<div class="bcoffer on">${ic("server", 20)}<div><b>Bash Cloud prices</b><p>You host on Bash Cloud, so every plan below is ${p.bashCloudDiscount}% off. Your Bash Cloud apps are also shielded live: attacks are blocked before they reach them.</p></div></div>`
      : `<div class="bcoffer">${ic("server", 20)}<div><b>Hosting on Bash Cloud?</b><p>Bash Cloud customers get ${p.trialDays.bashcloud} days of Lucent Shield free and ${p.bashCloudDiscount}% off every plan. Open your app in Bash Cloud and press <b>Activate my free protection</b>.</p></div></div>`;
    const usage = p.code === "admin" ? "" : `<div class="pusage"><div><span>Scans</span><b>${p.scansUsed} of ${p.scanLimit ?? "unlimited"} used</b></div><div><span>Monitored</span><b>${p.monitored} of ${p.monitorLimit ?? "unlimited"}</b></div><div><span>People</span><b>${p.members} of ${p.memberLimit ?? "unlimited"}</b></div>${p.endsAt ? `<div><span>${p.code === "trial" ? "Trial ends" : "Paid until"}</span><b>${new Date(p.endsAt).toLocaleDateString()}</b></div>` : ""}</div>`;
    const d = drawer(`<h2>Plans</h2><div class="sub">${esc(planLine(p))}</div>${usage}${trialBox}${bc}
      <div class="cycle" role="radiogroup" aria-label="Billing period"><button type="button" data-cycle="monthly" class="on">Monthly</button><button type="button" data-cycle="annual">Yearly: pay 10 months</button></div>
      <div class="plans" id="planCards"></div>
      <h3 class="ent-h">For larger organisations</h3>
      <div class="ent">${custom.map((e) => `<div class="plan small"><div class="pn"><b>${esc(e.name)}</b></div><p>${esc(e.blurb)}</p><ul>${e.features.map((f) => `<li>${esc(f)}</li>`).join("")}</ul><button class="ghost small" data-choose="${e.code}" type="button">Talk to us</button></div>`).join("")}</div>
      <p class="pfree">New accounts get ${p.trialDays.external} days free (${p.trialDays.bashcloud} days for Bash Cloud customers), once per person. Cancel any time.</p>
      <div id="payNote" class="paynote" hidden></div>
      <div id="payHist"></div>`);
    let BILL = null;
    const cur = (c, n) => (c === "USD" ? dollars(n) : naira(n));
    api("/api/v1/billing").then((b) => {
      BILL = b;
      paint();
      if (!b.payments.length) return;
      const word = { success: ["secure", "Paid"], pending: ["new", "Not finished"], failed: ["exposed", "Failed"], mismatch: ["exposed", "Wrong amount, not applied"] };
      d.querySelector("#payHist").innerHTML = `<h3 class="ent-h">Payments</h3><div class="payhist">${b.payments.map((x) => {
        const ed = p.editions.find((e) => e.code === x.edition)?.name || x.edition;
        const [cls, label] = word[x.status] || ["new", x.status];
        return `<div class="payrow"><div><b>${esc(ed)}</b>, ${x.periods} ${x.cycle === "annual" ? (x.periods === 1 ? "year" : "years") : (x.periods === 1 ? "month" : "months")}<div class="faint small">${new Date(x.paidAt || x.createdAt).toLocaleDateString()}${x.planUntil ? `, paid until ${new Date(x.planUntil).toLocaleDateString()}` : ""}</div></div><div class="payamt">${cur(x.currency, x.amount)}<span class="tag ${cls}">${label}</span></div></div>`;
      }).join("")}</div>`;
    }).catch(() => {});
    const payForm = (e) => {
      const q = e[cycle], unit = cycle === "annual" ? ["year", "years"] : ["month", "months"];
      const cs = BILL.currencies;
      return `<b>${esc(e.name)}, paid ${cycle === "annual" ? "yearly" : "monthly"}</b>
        <div class="payform"><label>For <select id="payPeriods">${[1, 2, 3, 6, 12].map((m) => `<option value="${m}">${m} ${m === 1 ? unit[0] : unit[1]}</option>`).join("")}</select></label>
        ${cs.length > 1 ? `<label>In <select id="payCur">${cs.map((c) => `<option value="${c}">${c === "NGN" ? "Naira" : "US dollars"}</option>`).join("")}</select></label>` : ""}</div>
        <button class="btn" id="payGo" type="button"></button>
        <p class="faint small">You pay on Paystack's page by card, bank transfer or USSD. Lucent Shield never sees your card. The plan switches on as soon as Paystack confirms the payment${q.discount ? `, with your ${q.discount}% Bash Cloud discount` : ""}.</p>`;
    };
    const wirePay = (n, e) => {
      const btn = n.querySelector("#payGo");
      const total = () => { const m = Number(n.querySelector("#payPeriods").value), c = n.querySelector("#payCur")?.value || "NGN"; return { m, c, label: cur(c, c === "USD" ? Math.round(e[cycle].usd * 100) * m / 100 : e[cycle].ngn * m) }; };
      const show = () => { btn.textContent = `Pay ${total().label} with Paystack`; };
      n.querySelectorAll("select").forEach((x) => { x.onchange = show; });
      show();
      btn.onclick = async () => {
        const t = total();
        btn.disabled = true; btn.textContent = "Opening Paystack…";
        try { const r = await api("/api/v1/billing/checkout", { method: "POST", body: { plan: e.code, cycle, periods: t.m, currency: t.c } }); location.href = r.url; }
        catch (ex) { btn.disabled = false; show(); alert(ex.message); }
      };
    };
    const paint = () => {
      d.querySelector("#planCards").innerHTML = priced.map(card).join("");
      d.querySelectorAll("[data-cycle]").forEach((b) => b.classList.toggle("on", b.dataset.cycle === cycle));
      d.querySelectorAll("[data-choose]").forEach((b) => { b.onclick = () => {
        const n = d.querySelector("#payNote"); n.hidden = false;
        const e = p.editions.find((x) => x.code === b.dataset.choose);
        const price = e[cycle] ? ` (${naira(e[cycle].ngn)} ${cycle === "annual" ? "a year" : "a month"})` : "";
        const who = p.contact ? `email <a href="mailto:${esc(p.contact)}?subject=${encodeURIComponent("Lucent Shield " + e.name)}">${esc(p.contact)}</a> from your account's email address` : "contact the Lucent Shield team";
        n.classList.toggle("paybox", !!(e.monthly && BILL?.online && BILL.canPay));
        if (!e.monthly) n.innerHTML = `<b>${esc(e.name)} is set up by agreement.</b> To talk about it, ${who}.`;
        else if (BILL?.online && BILL.canPay) { n.innerHTML = payForm(e); wirePay(n, e); }
        else if (BILL?.online) n.innerHTML = `<b>Only an owner of this organisation can pay.</b> Ask one of them to open Plans and choose ${esc(e.name)}.`;
        else n.innerHTML = `<b>Online payment is not set up here.</b> To start ${esc(e.name)} now${price}, ${who}, and it is switched on as soon as payment arrives.`;
        n.scrollIntoView({ block: "nearest", behavior: "smooth" });
      }; });
    };
    d.querySelectorAll("[data-cycle]").forEach((b) => { b.onclick = () => { cycle = b.dataset.cycle; paint(); }; });
    paint();
  }

  function setBell(n) { UNREAD = n; const b = document.getElementById("bellBadge"); if (b) { b.hidden = !n; b.textContent = n > 99 ? "99+" : n; } }

  function renderView() {
    const el = document.getElementById("view");
    if (VIEW !== "overview") O.leave();
    if (VIEW === "overview") O.view(el, { ...ctxNow(), me: ME });
    else if (VIEW === "dashboard") el.innerHTML = dashboardView();
    else if (VIEW === "assets") { el.innerHTML = assetsView(); wireAssets(); }
    else if (VIEW === "reports" || VIEW === "scans") el.innerHTML = reportsView();
    else if (VIEW === "settings") { el.innerHTML = settingsView(); wireSettings(); }
    else if (VIEW === "admin" && ADMIN) { el.innerHTML = `<div class="empty">Loading the admin view…</div>`; loadAdmin(); }
    else if (VIEW === "org") W.orgView(el, ctxNow());
    else if (VIEW === "ledger") W.ledgerView(el, ctxNow());
    else if (VIEW === "integrations") W.integrationsView(el, ctxNow());
    else if (VIEW === "findings") W.findingsView(el, ctxNow());
    else if (VIEW === "incidents") W.incidentsView(el, ctxNow());
    else if (VIEW === "remediation") W.healerView(el, ctxNow());
    else if (VIEW === "compliance") W.complianceView(el, ctxNow());
    else if (VIEW === "departments") W.departmentsView(el, ctxNow());
    if (VIEW === "dashboard") wireDashboard();
    // Invitations, and a clear note when this role cannot change anything.
    const notes = W.invitesBanner(INVITES) + (ORG && !can("assets.write") ? `<div class="pnl note-pnl">${ic("key", 16)}<div>You have <b>${esc(ROLE)}</b> access to <b>${esc(ORG.name)}</b>: you can look, but not scan or change anything.</div></div>` : "");
    if (notes) { el.insertAdjacentHTML("afterbegin", notes); W.wireInvites(el); }
  }

  // ---------- dashboard ----------
  // The dashboard follows the real order of work: 1) choose a scan type and
  // scan, watching the findings stream in, 2) monitor the asset, which closes
  // the padlock and keeps watching it. The padlock always shows ONE asset.
  const SCAN_TYPES = [
    { kind: "repo", icon: "code", title: "White box", sub: "Your code: secrets, risky code, vulnerable packages", ph: "https://github.com/you/your-repo", btn: "Scan code" },
    { kind: "web", icon: "mask", title: "Black box", sub: "Your live website, seen from outside", ph: "https://yoursite.com", btn: "Scan website" },
    { kind: "artifact", icon: "finger", title: "Forensics", sub: "Examine a file on this server", ph: "/path/to/evidence", btn: "Examine" },
  ];
  const typesFor = () => SCAN_TYPES.filter((t) => ADMIN || t.kind !== "artifact");
  const openBad = (a) => (a?.counts?.critical || 0) + (a?.counts?.high || 0);
  const openAny = (a) => openBad(a) + (a?.counts?.medium || 0) + (a?.counts?.low || 0);
  const hostOf = (t) => String(t || "").replace(/^https?:\/\//i, "").replace(/\/.*$/, "");

  /** What the padlock shows for one asset. Closed only when it is monitored. */
  function lockState(a) {
    if (!a) return "new";
    if (a.shield === "scanning") return "scanning";
    if (!a.lastScanAt) return a.kind === "web" && !a.verified ? "unverified" : "new";
    if (a.shield === "new") return "unreached";
    if (a.monitor) return openBad(a) ? "watching" : "secure";
    if (openBad(a)) return "exposed";
    if (openAny(a)) return "at_risk";
    return "ready";
  }
  const LOCK_WORD = { unreached: "NOT REACHED", new: "", unverified: "NOT VERIFIED", scanning: "SCANNING", exposed: "EXPOSED", at_risk: "OPEN", ready: "NOT MONITORED", watching: "MONITORED", secure: "MONITORED", securing: "LOCKING" };
  /** Only a site that really sits behind Lucent Shield on Bash Cloud is called shielded. */
  const lockWord = (st, a) => (liveRed(a) && (st === "secure" || st === "watching") ? "ALERT" : a?.shielded && (st === "secure" || st === "watching") ? "SHIELDED" : LOCK_WORD[st] || "");
  // ---------- live monitoring: problems on the map the moment they happen ----------
  const NODES = { code: "Code", api: "API", db: "Database", server: "Server" };
  const liveIssues = (a, node) => (a?.live?.issues || []).filter((i) => !node || i.node === node);
  const liveRed = (a) => liveIssues(a).some((i) => i.level === "red");
  const nodeCls = (a, node) => { const l = liveIssues(a, node); return l.some((i) => i.level === "red") ? "hot" : l.length ? "warm" : ""; };
  function secsAgo(iso) { if (!iso) return null; return Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000)); }
  function liveLineText(a, short = false) {
    const L = a?.live; if (!L || !a.monitor) return "";
    const s = secsAgo(L.checkedAt);
    const red = liveIssues(a).filter((i) => i.level === "red").length;
    const head = red ? `${red} problem${red === 1 ? "" : "s"} right now. Tap the red part of the map.` : L.ok === false ? "Not answering." : "All clear.";
    return `${short ? "" : `${head} `}Watched live: checked ${s === null ? "a moment ago" : s < 2 ? "just now" : `${s} seconds ago`}, every ${L.every} seconds.`;
  }
  function openLive(a, node) {
    const list = liveIssues(a, node);
    const body = list.length ? list.map((i) => `<div class="liveissue ${i.level}">
        <div class="lih"><span class="dot"></span><b>${esc(i.title)}</b></div>
        <p>${esc(i.detail)}</p>
        ${i.where ? `<p class="where">Where: ${/^https?:/i.test(i.where) ? `<a href="${esc(i.where)}" target="_blank" rel="noopener">${esc(i.where)}</a>` : esc(i.where)}</p>` : ""}
        <p class="fix"><b>How to fix it:</b> ${esc(i.fix)}</p>
        <div class="faint small">Seen ${timeAgo(i.since)}${i.source === "bashcloud" ? ", reported by Bash Cloud" : ", by the live check"}. It clears by itself once it is fixed.</div>
      </div>`).join("") : `<div class="clean-note">Nothing wrong with the ${esc(NODES[node] || "site")} right now. Lucent Shield keeps watching.</div>`;
    const d = drawer(`<h2>${esc(a.name)}: ${esc(NODES[node] || "Live")}</h2><div class="sub" style="word-break:normal">${esc(liveLineText(a, true))}</div>${body}
      <div class="row" style="margin-top:14px;gap:8px;display:flex;flex-wrap:wrap"><button class="ghost" data-x="report">Full report</button><button class="ghost" data-x="scan">Scan again now</button></div>`);
    d.querySelector('[data-x="report"]').onclick = () => { d.close(); openReport(a.id); };
    d.querySelector('[data-x="scan"]').onclick = () => { d.close(); runScan(a); };
  }

  function statsView() {
    const total = ASSETS.length, prot = ASSETS.filter((a) => a.monitor).length, exposed = ASSETS.filter((a) => openBad(a) > 0).length;
    const stat = (cls, icon, label, n, sub, subcls = "") => `<div class="stat"><div class="si ${cls}">${ic(icon, 20)}</div><div><div class="l">${label}</div><div class="n">${n}</div><div class="sub ${subcls}">${sub}</div></div></div>`;
    return `<div class="stats">
      ${stat("blue", "globe", "Assets", total, `${ASSETS.filter((a) => !a.lastScanAt).length} not scanned yet`)}
      ${stat("green", "shield", "Monitored", prot, prot ? `${ASSETS.filter((a) => a.shielded).length} shielded on Bash Cloud` : "Press Monitor after a scan", prot ? "ok" : "")}
      ${stat("red", "alert", "Exposed", exposed, exposed ? "Critical or high issues open" : "No critical or high issues", exposed ? "bad" : "ok")}
      ${stat("violet", "radar", "Scans run", TOTAL_SCANS, "by your account")}
    </div>`;
  }

  function shieldLockSvg() {
    return `<svg class="biglock" viewBox="0 0 160 180" aria-hidden="true">
      <ellipse class="glow" cx="80" cy="98" rx="70" ry="64"/>
      <path class="shield" d="M80 6 L146 30 V84 C146 128 118 160 80 174 C42 160 14 128 14 84 V30 Z"/>
      <g transform="translate(35 40) scale(.75)">
        <path class="shackle" d="M38 58 V42 a22 22 0 0 1 44 0 V58"/>
        <rect class="body" x="26" y="58" width="68" height="62" rx="14"/>
        <circle class="keyhole" cx="60" cy="86" r="7"/><rect class="stem" x="57" y="88" width="6" height="16" rx="3"/>
      </g>
    </svg>`;
  }

  function lockView(a, st) {
    const nb = (cls, node, inner) => { const c = nodeCls(a, node); return `<span class="node ${cls} ${c}" data-live="${node}" ${c ? `role="button" tabindex="0" aria-label="${NODES[node]}: problem, tap for details"` : ""}><span class="lbl">${inner}</span></span>`; };
    return `<div class="herolock ${st}${liveRed(a) && a?.monitor ? " alert" : ""}" id="herolock">
      <div class="halo"></div><div class="rings"></div>
      <div class="orbit">
        <svg class="wires" viewBox="-160 -160 320 320" aria-hidden="true">
          <circle class="track" cx="0" cy="0" r="140"/>
          <line class="wire ${nodeCls(a, "code")}" x1="0" y1="-92" x2="0" y2="-140"/><line class="wire ${nodeCls(a, "api")}" x1="80" y1="0" x2="140" y2="0"/>
          <line class="wire ${nodeCls(a, "db")}" x1="0" y1="92" x2="0" y2="140"/><line class="wire ${nodeCls(a, "server")}" x1="-80" y1="0" x2="-140" y2="0"/>
        </svg>
        ${nb("nT", "code", ic("code", 18))}
        ${nb("nR", "api", "API")}
        ${nb("nB", "db", ic("db", 18))}
        ${nb("nL", "server", ic("server", 18))}
      </div>
      ${flowIcon(a)}
      <div class="scanline"></div>
      ${shieldLockSvg()}
      <div class="statusword" id="statusword">${lockWord(st, a)}</div>
      ${a ? `<div class="lockname">${esc(a.name)}</div>` : ""}
    </div>`;
  }

  /** The panel under the log: what to do next with the asset on the padlock. */
  function nextStep(a) {
    if (!a) return "";
    const st = lockState(a);
    if (st === "unverified") return `<div class="next">
      <div class="nt"><b>Prove you own ${esc(hostOf(a.target))}</b><span>Lucent Shield scans a website only after its owner proves control of it.</span></div>
      <button class="btn" data-act="verify" data-id="${a.id}">Verify ownership</button></div>`;
    if (!a.lastScanAt) return `<div class="next"><div class="nt"><b>${esc(a.name)} is ready to scan</b></div><button class="btn" data-act="scan" data-id="${a.id}">Scan now</button></div>`;
    if (st === "unreached") return `<div class="next">
      <div class="nt"><b>${esc(a.name)} could not be checked</b><span>${a.kind === "web" ? "The site did not answer. Check the address is right and the site is online, then scan again." : "The repository could not be downloaded. Check the address. Private repositories cannot be read yet."}</span></div>
      <button class="btn" data-act="scan" data-id="${a.id}">Scan again</button></div>`;
    if (!a.monitor) return `<div class="next protect">
      <div class="nt"><b>Monitor ${esc(a.name)}</b><span>Lucent Shield watches it live: a quick check every few seconds, secret files every minute, and a full scan every hour. The moment something goes wrong, that part of the map turns red and you get an alert. ${a.shielded ? "It is also shielded on Bash Cloud, so attacks are blocked before they reach it." : "Apply the fixes to make it safe. To block attacks as they happen, host it on Bash Cloud."}</span></div>
      <div class="na">${openAny(a) ? `<button class="ghost" data-act="report" data-id="${a.id}">See the fixes</button>` : ""}<button class="btn" data-act="protect" data-id="${a.id}">${ic("shield", 16)} Monitor</button></div></div>`;
    const red = liveIssues(a).filter((i) => i.level === "red");
    if (red.length) return `<div class="next on livealert">
      <div class="nt"><b>${esc(red[0].title)}${red.length > 1 ? ` (and ${red.length - 1} more)` : ""}</b>
      <span>Seen ${timeAgo(red[0].since)} on the ${esc(NODES[red[0].node])}.${red[0].where ? ` Where: ${esc(red[0].where)}` : ""}</span>
      <span class="liveline" id="liveline">${esc(liveLineText(a))}</span></div>
      <div class="na"><button class="btn danger" data-act="live" data-node="${red[0].node}" data-id="${a.id}">Show me</button></div></div>`;
    return `<div class="next on">
      <div class="nt"><b>${openBad(a) ? `Monitored, with ${openBad(a)} ${openBad(a) === 1 ? "fix" : "fixes"} still to make` : a.shielded ? "Shielded and monitored" : "Monitored, no serious issues found"}</b>
      <span>${openBad(a) ? "Lucent Shield is watching it, but it is not safe until these are fixed. The padlock turns green once a scan confirms they are." : a.shielded ? "Attacks are blocked before they reach it, and Lucent Shield alerts you if anything changes." : "Lucent Shield alerts you if anything changes. It finds problems; it does not block attacks on sites hosted elsewhere."} Last full scan ${timeAgo(a.lastScanAt)}.</span>${a.live ? `<span class="liveline" id="liveline">${esc(liveLineText(a))}</span>` : ""}</div>
      <div class="na"><button class="ghost" data-act="report" data-id="${a.id}">Report</button><button class="ghost" data-act="scan" data-id="${a.id}">Scan again</button></div></div>`;
  }

  function heroView() {
    const a = focusAsset();
    const st = lockState(a);
    const type = typesFor().find((t) => t.kind === SCAN_KIND) || typesFor()[1] || typesFor()[0];
    const title = !a ? "Scan, then monitor" : st === "secure" ? (a.shielded ? `${esc(a.name)} is shielded` : `${esc(a.name)} is monitored`) : st === "watching" ? `${esc(a.name)} is being watched` : st === "exposed" ? `${esc(a.name)} is exposed` : st === "unverified" ? `Verify ${esc(hostOf(a.target))}` : `${esc(a.name)}`;
    const step = !a || !a.lastScanAt ? 1 : a.monitor ? 3 : 2;
    return `<div class="hero ${st}" id="hero">
      <div class="heroL">
        <span class="live"><span class="dot"></span>${a?.shielded && (st === "secure" || st === "watching") ? "Shielded on Bash Cloud" : st === "secure" || st === "watching" ? "Monitoring" : "Lucent Shield"}</span>
        <h1 id="heroTitle">${title}</h1>
        <ol class="stepper">
          <li class="${step > 1 ? "done" : "on"}"><span>1</span>Scan</li>
          <li class="${step === 2 ? "on" : step > 2 ? "done" : ""}"><span>2</span>Monitor</li>
        </ol>
        <div class="types" role="tablist" aria-label="Scan type">${typesFor().map((t) => `<button role="tab" class="type ${t.kind === type.kind ? "on" : ""}" data-type="${t.kind}" aria-selected="${t.kind === type.kind}">${ic(t.icon, 16)}<span><b>${t.title}</b><small>${t.sub}</small></span></button>`).join("")}</div>
        <div class="scanbar" id="heroScanbar">
          <div class="in">${ic(type.kind === "repo" ? "code" : type.kind === "artifact" ? "finger" : "globe", 16)}<input id="quickUrl" placeholder="${type.ph}" maxlength="2000" aria-label="What to scan"></div>
          <button class="go" id="quickGo">${type.btn}</button>
        </div>
        <div class="err" id="quickErr" role="alert"></div>
        <div class="seq" id="heroSeq" hidden><div class="logstream" id="logstream"></div></div>
        <div id="nextStep">${nextStep(a)}</div>
      </div>
      ${lockView(a, st)}
    </div>`;
  }

  function dashboardView() {
    const preview = ASSETS.slice(0, 5).map((a) => `<div class="row" data-focus="${a.id}" style="cursor:pointer">
      <span class="dotline" style="background:${dotColor(a)}"></span>
      <div class="rt"><div class="t">${esc(a.name)}</div><div class="s">${KIND_LABEL[a.kind]} · ${a.lastScanAt ? `scanned ${timeAgo(a.lastScanAt)}` : a.kind === "web" && !a.verified ? "ownership not verified" : "not scanned"}</div></div>
      ${a.monitor ? `<span class="tag secure">${a.shielded ? "Shielded" : "Monitored"}</span>` : a.lastScanAt ? `<span class="tag ${a.shield}">${STATE_LABEL[a.shield]}</span>` : `<span class="tag new">New</span>`}</div>`).join("") || `<div class="empty">Nothing yet. Choose a scan type above and scan something you own.</div>`;
    const activity = buildActivity().slice(0, 7).map((e) => `<div class="row"><span class="dotline" style="background:${e.color}"></span><div class="rt"><div class="t">${esc(e.text)}</div><div class="s">${timeAgo(e.when)}</div></div></div>`).join("") || `<div class="empty">No activity yet.</div>`;
    return statsView() + heroView() + `<div class="cols two">
      <div class="pnl"><div class="ph"><h3>${ic("assets", 16)} Your assets</h3><button class="all" data-view="assets">View all</button></div>${preview}</div>
      <div class="pnl"><div class="ph"><h3>${ic("reports", 16)} Recent activity</h3><button class="all" id="actAll">Alerts</button></div>${activity}</div>
    </div>`;
  }

  function dotColor(a) {
    const st = lockState(a);
    return st === "secure" ? "var(--green)" : st === "exposed" || st === "watching" && openBad(a) ? "var(--red)" : st === "at_risk" ? "var(--amber)" : "var(--muted)";
  }

  /** Only things that really happened, recorded by the server. */
  function buildActivity() {
    const color = { added: "var(--muted)", verified: "var(--cyan)", "protect-on": "var(--green)", "protect-off": "var(--amber)", removed: "var(--muted)" };
    const items = EVENTS.map((e) => ({ text: e.text, when: e.at, color: e.type === "scan" || e.type === "autoscan" ? (e.shield === "exposed" ? "var(--red)" : e.shield === "at_risk" ? "var(--amber)" : "var(--green)") : color[e.type] || "var(--muted)" }));
    for (const al of ALERTS) items.push({ text: al.message.replace(/^[🔓🔒]\s*Lucent Shield:\s*/, ""), when: al.at, color: al.type === "recovered" ? "var(--green)" : "var(--red)" });
    return items.sort((x, y) => new Date(y.when) - new Date(x.when));
  }

  function wireDashboard() {
    const go = document.getElementById("quickGo"), url = document.getElementById("quickUrl");
    const run = () => startScan(SCAN_KIND, url.value.trim());
    if (go) go.onclick = run;
    if (url) url.onkeydown = (e) => { if (e.key === "Enter") run(); };
    document.getElementById("view").onclick = (e) => {
      const t = e.target.closest("[data-type]")?.dataset.type;
      if (t) { SCAN_KIND = t; renderView(); document.getElementById("quickUrl")?.focus(); return; }
      const act = e.target.closest("[data-act]");
      if (act) {
        const a = ASSETS.find((x) => x.id === act.dataset.id); if (!a) return;
        const k = act.dataset.act;
        if (k === "verify") openVerify(a, (fresh) => runScan(fresh));
        else if (k === "scan") runScan(a);
        else if (k === "protect") protect(a);
        else if (k === "report") openReport(a.id);
        else if (k === "live") openLive(a, act.dataset.node);
        return;
      }
      const ln = e.target.closest(".node[data-live].hot, .node[data-live].warm");
      if (ln) { const a = focusAsset(); if (a) openLive(a, ln.dataset.live); return; }
      const f = e.target.closest("[data-focus]")?.dataset.focus;
      if (f) { FOCUS = f; renderView(); window.scrollTo({ top: 0, behavior: "smooth" }); return; }
      const view = e.target.closest("[data-view]")?.dataset.view;
      if (view) { VIEW = view; shell(); renderView(); }
      else if (e.target.id === "actAll") openAlerts();
    };
    document.getElementById("view").onkeydown = (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const ln = e.target.closest?.(".node[data-live].hot, .node[data-live].warm");
      if (ln) { e.preventDefault(); const a = focusAsset(); if (a) openLive(a, ln.dataset.live); }
    };
  }

  // ---------- the live scan and monitor sequences ----------
  const heroEl = (id) => document.getElementById(id);
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  function setLock(state, asset) {
    const l = heroEl("herolock"), h = heroEl("hero");
    if (l) l.className = "herolock " + state;
    if (h) h.className = "hero " + state;
    const s = heroEl("statusword"); if (s) s.textContent = lockWord(state, asset);
    const live = h?.querySelector(".live"); if (live) live.lastChild.textContent = asset?.shielded && (state === "secure" || state === "watching") ? "Shielded on Bash Cloud" : state === "secure" || state === "watching" ? "Monitoring" : "Lucent Shield";
    if (asset) {
      const step = !asset.lastScanAt ? 1 : asset.monitor ? 3 : 2;
      h?.querySelectorAll(".stepper li").forEach((li, i) => { li.className = i + 1 < step ? "done" : i + 1 === step ? "on" : ""; });
    }
  }
  function setTitle(t) { const e = heroEl("heroTitle"); if (e) e.textContent = t; }
  function startLog() {
    const s = heroEl("heroSeq"); if (s) s.hidden = false;
    const ls = heroEl("logstream"); if (ls) ls.innerHTML = "";
    const n = heroEl("nextStep"); if (n) n.innerHTML = "";
  }
  function logLine(cls, html) {
    const ls = heroEl("logstream"); if (!ls) return;
    const mark = cls === "ok" ? "✓" : cls === "bad" ? "✕" : cls === "warn" ? "!" : cls === "run" ? "›" : "·";
    const d = document.createElement("div"); d.className = "logline";
    d.innerHTML = `<span class="${cls || "run"}">${mark}</span> ${html}`;
    ls.appendChild(d); while (ls.children.length > 7) ls.removeChild(ls.firstChild);
  }
  const sevClass = (s) => (s === "critical" || s === "high" ? "bad" : s === "medium" ? "warn" : "");

  function quickErr(msg) { const e = heroEl("quickErr"); if (e) e.textContent = msg || ""; }

  /** Step 1: the scan type and target typed into the hero. */
  async function startScan(kind, raw) {
    quickErr("");
    let target = raw.trim();
    if (!target) return quickErr(kind === "repo" ? "Paste the address of your repository." : kind === "web" ? "Type the address of your website." : "Type the path of the file.");
    if (kind === "web") {
      if (!/^https?:\/\//i.test(target)) target = "https://" + target;
      try { const u = new URL(target); if (!u.hostname.includes(".")) throw 0; target = `${u.protocol}//${u.host}`; } catch { return quickErr("That does not look like a website address, for example https://yoursite.com."); }
    }
    if (kind === "repo" && !ADMIN && !/^https:\/\/[\w.-]+\/[\w.-]+\/[\w.-]+/i.test(target)) return quickErr("Use the repository's web address, for example https://github.com/you/your-repo.");
    const existing = ASSETS.find((a) => a.kind === kind && a.target.replace(/\/$/, "").toLowerCase() === target.replace(/\/$/, "").toLowerCase());
    if (existing) { FOCUS = existing.id; renderView(); return runScan(existing); }
    const auth = await authorizeScan(kind, target);
    if (!auth) return;
    const name = kind === "repo" ? target.replace(/\.git$/, "").split("/").filter(Boolean).slice(-1)[0] : kind === "web" ? hostOf(target) : target.split(/[\\/]/).pop();
    let asset;
    // Someone limited to departments puts new assets in their first department.
    try { asset = (await api("/api/assets", { method: "POST", body: { name, kind, target, authorized: true, departmentId: DEPTS?.limited ? DEPTS.member[0]?.id ?? null : null } })).asset; }
    catch (ex) { return quickErr(ex.message); }
    await refresh();
    FOCUS = asset.id;
    const fresh = ASSETS.find((a) => a.id === asset.id) || asset;
    renderView();
    if (kind === "web" && !fresh.verified) { openVerify(fresh, (v) => runScan(v, auth)); return; }
    runScan(fresh, auth);
  }

  const LOG_STEPS = {
    web: (h) => [["run", `Resolving <b>${esc(h)}</b>`], ["run", "Opening a secure connection"], ["", "Checking HTTPS, the certificate and HSTS"], ["", "Reading the security headers"], ["", "Inspecting cookies"], ["", "Looking for files that should never be public"], ["", "Checking email spoofing protection"]],
    repo: (h) => [["run", `Downloading <b>${esc(h)}</b>`], ["", "Searching for leaked keys and passwords"], ["", "Checking risky code patterns"], ["", "Following request input through the code"], ["", "Checking packages for known vulnerabilities"], ["", "Reviewing Docker, CI and cloud settings"]],
    artifact: (h) => [["run", `Fingerprinting <b>${esc(h)}</b>`], ["", "Looking for secrets inside"], ["", "Checking for signs of tampering"]],
  };

  /** Runs a scan with the live log, then shows what to do next. */
  async function runScan(asset, auth) {
    if (SEQ) return;
    if (asset.kind === "web" && !asset.verified) return openVerify(asset, (v) => runScan(v, auth));
    if (!auth) { auth = await authorizeScan(asset.kind, asset.target); if (!auth) return; }
    if (VIEW !== "dashboard") { VIEW = "dashboard"; shell(); }
    FOCUS = asset.id;
    renderView();
    SEQ = true;
    startLog(); setLock("scanning"); setTitle(`Scanning ${asset.name}…`);
    const scanP = scanApi(asset.id, auth, asset.kind).then((r) => r, (ex) => ({ error: ex.message, code: ex.code }));
    for (const [c, t] of LOG_STEPS[asset.kind](asset.name)) { logLine(c, t); await wait(480); }
    logLine("run", "Scoring what was found…");
    const res = await scanP;
    await wait(350);
    const a = res?.asset;
    if (!a) { logLine("bad", esc(res?.error || "The scan could not finish. Check the address and try again.")); setLock(lockState(asset)); SEQ = false; if (res?.code === "plan_limit") openPlans(); return; }
    TOTAL_SCANS++;
    const findings = (a.findings || []).filter((f) => f.severity !== "info").sort((x, y) => SEVERITY_ORDER.indexOf(x.severity) - SEVERITY_ORDER.indexOf(y.severity));
    if (findings.length) {
      logLine("run", `${findings.length} issue${findings.length === 1 ? "" : "s"} found:`);
      for (const f of findings.slice(0, 7)) { await wait(380); logLine(sevClass(f.severity), `<b>${f.severity.toUpperCase()}</b> ${esc(f.title)}`); }
      if (findings.length > 7) { await wait(300); logLine("", `…and ${findings.length - 7} more in the report`); }
    } else {
      const note = (a.findings || []).find((f) => /^(scan|repo)\./.test(f.rule));
      logLine(note ? "warn" : "ok", note ? esc(note.title) : "No issues found");
    }
    if (a.shielded) { await wait(300); logLine("ok", "Shielded by Lucent Shield on Bash Cloud: attacks are blocked before they reach it"); }
    await wait(500);
    ASSETS = ASSETS.map((x) => (x.id === a.id ? { ...x, ...a } : x));
    const st = lockState({ ...asset, ...a });
    setLock(st, { ...asset, ...a });
    setTitle(st === "exposed" ? `${a.name} is exposed` : st === "secure" ? `${a.name}: no serious issues found` : st === "unreached" ? `${a.name} could not be checked` : a.name);
    if (st !== "unreached") logLine(openBad(a) ? "bad" : openAny(a) ? "warn" : "ok", openBad(a) ? `${openBad(a)} critical or high. Fix these first.` : openAny(a) ? "No critical or high issues." : "Clean.");
    const n = heroEl("nextStep"); if (n) n.innerHTML = nextStep({ ...asset, ...a });
    SEQ = false;
    refreshQuiet();
  }

  /** Step 2: Monitor. A standing permission to keep checking, then the padlock closes. */
  async function protect(asset) {
    const ok = await confirmBox({
      title: "Monitor " + asset.name,
      body: `<p>Lucent Shield will watch <b>${esc(asset.name)}</b> live: a quick visit every few seconds to see it is up and still has its security settings, a check for exposed secret files every minute, and a full scan every hour. The moment something goes wrong, that part of the map turns red and you get an alert. Monitoring finds problems; it does not block attacks or change your site.</p>
        <label class="chk2"><input type="checkbox" id="cbAuth"><span>I own ${asset.kind === "web" ? "this website" : "this code"} or am authorised to test it, and I permit Lucent Shield to keep checking it until I pause monitoring.</span></label>`,
      go: "Turn on monitoring", needCheck: true,
    });
    if (!ok) return;
    SEQ = true;
    startLog(); setLock("securing"); setTitle(`Setting up monitoring for ${asset.name}…`);
    let a;
    try { a = (await api(`/api/assets/${asset.id}/monitor`, { method: "POST", body: { on: true, authorized: true } })).asset; }
    catch (ex) { logLine("bad", esc(ex.message)); setLock(lockState(asset)); SEQ = false; if (ex.code === "plan_limit") openPlans(); return; }
    const steps = asset.kind === "web"
      ? ["Saving a baseline of the site's security settings", "Watching certificates, headers and public files", "Arming alerts for any change"]
      : ["Saving a baseline of the code's findings", "Watching for new secrets and vulnerable packages", "Arming alerts for any change"];
    for (const s of steps) { logLine("", s); await wait(520); logLine("ok", s.replace(/^(Saving|Watching|Arming)/, (m) => ({ Saving: "Saved", Watching: "Watching", Arming: "Armed" }[m]))); await wait(260); }
    ASSETS = ASSETS.map((x) => (x.id === a.id ? { ...x, ...a } : x));
    const st = lockState(a);
    setLock(st, a);
    setTitle(st === "secure" ? (a.shielded ? `${a.name} is shielded` : `${a.name} is monitored`) : `${a.name} is being watched`);
    if (a.shielded) logLine("ok", "Shielded on Bash Cloud: attacks are blocked before they reach it.");
    logLine(st === "secure" ? "ok" : "warn", st === "secure" ? "Monitoring is on. You will be alerted to any change." : `Monitoring is on. ${openBad(a)} critical or high ${openBad(a) === 1 ? "issue is" : "issues are"} still open: fix ${openBad(a) === 1 ? "it" : "them"} to turn the padlock green.`);
    const n = heroEl("nextStep"); if (n) n.innerHTML = nextStep(a);
    SEQ = false;
    refreshQuiet();
  }

  /** A small confirm dialog. Resolves true or false. */
  function confirmBox({ title, body, go, needCheck }) {
    return new Promise((resolve) => {
      const bg = document.createElement("div"); bg.className = "drawer-bg";
      const m = document.createElement("div"); m.className = "authbox"; m.setAttribute("role", "dialog"); m.setAttribute("aria-modal", "true");
      m.innerHTML = `<div class="ah">${ic("shield", 20)} ${esc(title)}</div>${body}
        <div class="arow"><button class="ghost" id="cbCancel">Cancel</button><button class="btn" id="cbGo" ${needCheck ? "disabled" : ""}>${esc(go)}</button></div>
        <div class="fine">This permission is recorded with a timestamp.</div>`;
      document.body.append(bg, m);
      const done = (v) => { bg.remove(); m.remove(); resolve(v); };
      bg.onclick = () => done(false);
      m.querySelector("#cbCancel").onclick = () => done(false);
      const b = m.querySelector("#cbGo"), c = m.querySelector("#cbAuth");
      if (c) c.onchange = () => { b.disabled = !c.checked; };
      b.onclick = () => { if (!b.disabled) { LAST_INPUT = m.querySelector("input:not([type=checkbox]), textarea")?.value || ""; done(true); } };
    });
  }
  let LAST_INPUT = "";

  // Explicit, per-run authorization before ANY test (white box, black box or
  // forensics). Required every time, even after the terms were accepted.
  // Resolves to false (cancelled) or { reference } once the operator affirms.
  function authorizeScan(kind, target) {
    return new Promise((resolve) => {
      const forensic = kind === "artifact";
      const label = kind === "repo" ? "white box (code) scan" : kind === "web" ? "black box (website) scan" : kind === "cloud" ? "read-only review of the cloud account" : "forensic examination";
      const noun = kind === "repo" ? "repository" : kind === "web" ? "website" : kind === "cloud" ? "cloud account" : "file or artifact";
      const bg = document.createElement("div"); bg.className = "drawer-bg";
      const m = document.createElement("div"); m.className = "authbox"; m.setAttribute("role", "dialog"); m.setAttribute("aria-modal", "true");
      m.innerHTML = `
        <div class="ah ${forensic ? "danger" : ""}">${ic("shield", 20)} ${forensic ? "Legal authorization required" : "Authorization required"}</div>
        <p>You are about to run a <b>${label}</b> of:</p>
        <div class="tgt">${esc(target)}</div>
        <p class="warn">${forensic
          ? "Forensic examination can reveal personal and sensitive data. You may only do it with lawful authority: ownership, written permission, or a warrant or court order. Doing it without authority is a serious offence, and the responsibility is entirely yours."
          : `Only scan systems you own or have explicit permission to test. Scanning a ${noun} you are not authorised to test may be illegal, and the responsibility is yours.`}</p>
        ${forensic ? `
        <label class="al">Authorization reference</label>
        <input class="aref" id="authRef" maxlength="200" placeholder="Warrant / court order / written-permission reference">
        <label class="chk2"><input type="checkbox" id="authLegal"><span>I attest that I hold lawful authority (ownership, written permission, or a warrant or court order) to examine this, and I can produce it on request.</span></label>` : ""}
        <label class="chk2"><input type="checkbox" id="authChk"><span>I own this ${noun} or have explicit authorisation to test it, and I give Lucent Shield permission to scan it.</span></label>
        <div class="arow"><button class="ghost" id="authCancel">Cancel</button><button class="btn" id="authGo" disabled>Authorise &amp; scan</button></div>
        <div class="fine">This authorisation${forensic ? " and reference are" : " is"} recorded with a timestamp.</div>`;
      document.body.append(bg, m);
      const done = (v) => { bg.remove(); m.remove(); resolve(v); };
      bg.onclick = () => done(false);
      m.querySelector("#authCancel").onclick = () => done(false);
      const chk = m.querySelector("#authChk"), go = m.querySelector("#authGo");
      const legal = m.querySelector("#authLegal"), ref = m.querySelector("#authRef");
      const sync = () => { go.disabled = !(chk.checked && (!forensic || (legal.checked && ref.value.trim()))); };
      chk.onchange = sync; if (forensic) { legal.onchange = sync; ref.oninput = sync; }
      go.onclick = () => { if (!go.disabled) done({ reference: forensic ? ref.value.trim() : "" }); };
    });
  }

  // Scan an asset through the API with the per-run authorization payload.
  function scanApi(id, auth, kind) {
    return api(`/api/assets/${id}/scan`, { method: "POST", body: { authorized: true, legal: kind === "artifact", reference: auth?.reference || "" } });
  }

  // Domain-ownership verification. The owner picks ONE method, follows its
  // steps, then presses Verify.
  function openVerify(asset, onVerified) {
    const host = hostOf(asset.target);
    const tok = asset.verifyToken;
    const proto = /^http:\/\//i.test(asset.target) ? "http" : "https";
    const fileUrl = `${proto}://${host}/.well-known/lucent-verify.txt`;
    const copyBtn = (v, label = "Copy") => `<button type="button" class="copy" data-copy="${esc(v)}">${label}</button>`;
    const d = drawer(`
      <h2>Verify you own ${esc(host)}</h2>
      <div class="sub">Lucent Shield scans a website only after you prove you control it. Pick one way, follow the steps, then press Verify.</div>
      <div class="vpick" role="radiogroup" aria-label="How to verify">
        <button type="button" role="radio" class="vopt on" data-m="file" aria-checked="true"><b>Upload a file</b><span>Best if you can change your site's files</span></button>
        <button type="button" role="radio" class="vopt" data-m="dns" aria-checked="false"><b>Add a DNS record</b><span>Best if you manage your domain's DNS</span></button>
        <button type="button" role="radio" class="vopt" data-m="ask" aria-checked="false"><b>Ask our team</b><span>Not technical? A person checks it for you</span></button>
      </div>
      ${asset.verifyRequest?.status === "pending" ? `<div class="vnote">You asked our team to confirm this site. We will contact you on ${esc(asset.verifyRequest.contact)}. You can still use a method above if it is quicker.</div>` : ""}
      ${asset.verifyRequest?.status === "declined" ? `<div class="vnote bad">Our team could not confirm this site${asset.verifyRequest.reason ? `: ${esc(asset.verifyRequest.reason)}` : "."} Try the file or DNS method, or ask your developer.</div>` : ""}
      <div class="vpane" data-pane="file">
        <ol class="vsteps">
          <li><div>Download your verification file. It holds your token and nothing else.</div><a class="btn small" href="data:text/plain;charset=utf-8,${encodeURIComponent(tok)}" download="lucent-verify.txt">Download lucent-verify.txt</a></li>
          <li><div>Put it on your site inside a folder called <code>.well-known</code>, so it opens at this address:</div><div class="tgt">${esc(fileUrl)} ${copyBtn(fileUrl)}</div>
            <div class="hint2">On Vercel, Next.js or Netlify: put it in <code>public/.well-known/lucent-verify.txt</code>, then push and wait for the deploy. On cPanel or plain hosting: upload it into <code>public_html/.well-known/</code>.</div></li>
          <li><div>Open the address. When it shows your token instead of an error page, press Verify.</div><a class="ghost small" href="${esc(fileUrl)}" target="_blank" rel="noopener noreferrer">Open the address</a></li>
        </ol>
      </div>
      <div class="vpane" data-pane="dns" hidden>
        <ol class="vsteps">
          <li><div>Open the DNS settings where your domain is managed (Vercel → Domains, Cloudflare → DNS, or your registrar).</div></li>
          <li><div>Add a record with these values:</div>
            <table class="dns"><tr><th>Type</th><td><code>TXT</code></td></tr><tr><th>Name</th><td><code>@</code> <span class="hint2">(or ${esc(host)})</span></td></tr><tr><th>Value</th><td><code>lucent-verify=${esc(tok)}</code> ${copyBtn(`lucent-verify=${tok}`)}</td></tr></table></li>
          <li><div>Save it, wait a few minutes, then press Verify. DNS changes can take up to an hour.</div></li>
        </ol>
      </div>
      <div class="vpane" data-pane="ask" hidden>
        <p class="vp">A person on the Lucent Shield team contacts you and checks, with you, that you really own or run <b>${esc(host)}</b>, for example by seeing you log in to its hosting or domain account, or through its official email. Only then can it be scanned. This usually takes one working day.</p>
        <form id="askForm" class="tsform wide">
          <label class="lf">How are you connected to this website?<textarea name="note" rows="3" maxlength="1000" placeholder="For example: I own the business, and my developer built the site on Vercel for me."></textarea></label>
          <label class="lf">Phone number or email we can reach you on<input name="contact" maxlength="200" autocomplete="tel"></label>
          <button class="btn" type="submit">Send request</button><div class="err" id="askErr" role="alert"></div>
        </form>
      </div>
      <div class="dev" data-dev><a class="ghost small" href="mailto:?subject=${encodeURIComponent(`Please verify ${host} for Lucent Shield`)}&body=${encodeURIComponent(`Hi,\n\nPlease help me prove I own ${host} so Lucent Shield can check its security. Either:\n\n1. Create a file at ${fileUrl} containing only this text:\n${tok}\n\nor\n\n2. Add a DNS TXT record on ${host}: name @, value lucent-verify=${tok}\n\nThen tell me, and I will press Verify.\n\nThank you.`)}">Email these steps to my developer</a></div>
      <div class="arow"><button class="btn" id="vGo">Verify ownership</button></div>
      <div class="vstatus" id="vStatus" role="status"></div>`);
    d.querySelectorAll(".vopt").forEach((b) => b.onclick = () => {
      d.querySelectorAll(".vopt").forEach((x) => { x.classList.toggle("on", x === b); x.setAttribute("aria-checked", String(x === b)); });
      d.querySelectorAll(".vpane").forEach((p) => { p.hidden = p.dataset.pane !== b.dataset.m; });
      const ask = b.dataset.m === "ask";
      d.querySelector("#vGo").hidden = ask; d.querySelector("[data-dev]").hidden = ask;
    });
    const askF = d.querySelector("#askForm");
    askF.onsubmit = async (e) => {
      e.preventDefault();
      const er = d.querySelector("#askErr"); er.textContent = "";
      try {
        await api(`/api/assets/${asset.id}/verify-request`, { method: "POST", body: { note: askF.note.value, contact: askF.contact.value } });
        askF.outerHTML = `<div class="vstatus ok">Request sent. Our team will contact you, usually within one working day. You will see it in Recent activity when it is confirmed.</div>`;
        refreshQuiet();
      } catch (ex) { er.textContent = ex.message; }
    };
    d.querySelectorAll("[data-copy]").forEach((b) => b.onclick = async () => {
      try { await navigator.clipboard.writeText(b.dataset.copy); b.textContent = "Copied"; setTimeout(() => { b.textContent = "Copy"; }, 1500); } catch { b.textContent = "Select and copy"; }
    });
    const st = d.querySelector("#vStatus"), go = d.querySelector("#vGo");
    go.onclick = async () => {
      st.textContent = "Checking…"; st.className = "vstatus"; go.disabled = true;
      try {
        const r = await api(`/api/assets/${asset.id}/verify`, { method: "POST" });
        if (r.verified) {
          st.textContent = "Verified. You own this site."; st.className = "vstatus ok";
          await refresh();
          setTimeout(() => { d.close(); const fresh = ASSETS.find((a) => a.id === asset.id) || { ...asset, verified: true }; if (onVerified) onVerified(fresh); else renderView(); }, 900);
          return;
        }
        st.textContent = d.querySelector('.vopt[data-m="dns"]').classList.contains("on")
          ? "The record was not found yet. DNS can take a while; try again in a few minutes."
          : `The file was not found at ${fileUrl}, or it does not contain your token. Open that address to check it shows the token, then try again.`;
        st.className = "vstatus bad";
      } catch (ex) { st.textContent = ex.message; st.className = "vstatus bad"; }
      go.disabled = false;
    };
  }

  // ---------- assets view ----------
  function assetsView() {
    return `<form class="add${DEPTS?.forAssets?.length ? " with-dept" : ""}" id="addForm">
        <div class="field"><label>Name</label><input name="name" placeholder="My website" required maxlength="100"></div>
        <div class="field"><label>Kind</label><select name="kind">
          <option value="repo">Code repo (white box)</option><option value="web">Website (black box)</option>${ADMIN ? `<option value="artifact">Artifact (forensics)</option>` : ""}
        </select></div>
        ${DEPTS?.forAssets?.length ? `<div class="field"><label>Department</label><select name="department">${DEPTS.limited ? "" : `<option value="">None</option>`}${DEPTS.forAssets.map((x) => `<option value="${esc(x.id)}" ${DEPTS.member[0]?.id === x.id ? "selected" : ""}>${esc(x.name)}</option>`).join("")}</select></div>` : ""}
        <div class="field"><label>Target</label><input name="target" placeholder="${ADMIN ? "https://github.com/you/repo  ·  /path/on/server  ·  https://yoursite.com" : "https://github.com/you/repo  ·  https://yoursite.com"}" required maxlength="2000"></div>
        <button class="btn" type="submit">Add & scan</button>
        <div class="err" id="addErr"></div>
      </form>
      <div class="grid" id="grid">${ASSETS.length ? ASSETS.map(cardHtml).join("") : `<div class="empty">No assets yet. Add one above.</div>`}</div>`;
  }

  function cardHtml(a) {
    const pills = [["c", a.counts.critical, "critical"], ["h", a.counts.high, "high"], ["m", a.counts.medium, "medium"], ["l", a.counts.low, "low"]]
      .filter(([, n]) => n).map(([cl, n, l]) => `<span class="pill ${cl}">${n} ${l}</span>`).join("");
    const unverified = a.kind === "web" && !a.verified;
    return `<div class="card s-${a.shield}" data-id="${a.id}">
      <span class="kind">${KIND_LABEL[a.kind] || a.kind}</span>
      ${a.kind !== "artifact" && a.kind !== "host" && a.lastScanAt ? `<button class="mon ${a.monitor ? "on" : ""}" data-act="mon" title="${a.monitor ? "Monitored. Click to pause" : "Not monitored. Click to monitor"}">${a.monitor ? (a.shielded ? "● shielded" : "● monitored") : "○ not monitored"}</button>` : ""}
      ${can("assets.write") ? `<button class="del" data-act="del" title="Remove">✕</button>` : ""}
      ${lockSvg("padlock")}
      <div class="name">${esc(a.name)}</div>
      <div class="target">${esc(a.target)}</div>
      ${unverified ? `<div class="unver">⚠ Ownership not verified</div>` : a.kind === "web" ? `<div class="ver">✓ Ownership ${a.verifiedBy === "bashcloud" ? "vouched for by Bash Cloud" : "verified"}</div>` : ""}
      ${a.provider === "bashcloud" && a.deployment ? `<div class="hostline">${ic("server", 13)} Hosted on Bash Cloud${a.deployment.commit ? ` · version ${esc(a.deployment.commit.slice(0, 7))}` : ""}${a.deployment.deployedAt ? ` · deployed ${timeAgo(a.deployment.deployedAt)}` : ""}</div>` : ""}
      ${a.scanQueued ? `<div class="hostline">First assessment queued</div>` : ""}
      ${a.kind === "cloud" && a.cloud ? `<div class="hostline">${ic("globe", 13)} AWS account ${esc(a.cloud.accountId)} · key ${esc(a.cloud.keyHint)}</div>` : ""}
      ${a.kind === "host" ? `<div class="hostline">${ic("server", 13)} ${a.host?.silentSince ? `Agent silent since ${timeAgo(a.host.silentSince)}` : a.host?.lastReportAt ? `Agent reported ${timeAgo(a.host.lastReportAt)} · ${a.host.containers?.length ?? 0} containers` : "Waiting for the agent's first report"}</div>` : ""}
      <div class="state">${STATE_LABEL[a.shield]}</div>
      ${pills ? `<div class="counts">${pills}</div>` : ""}
      ${a.lastScanAt ? `<div class="scanned">scanned ${timeAgo(a.lastScanAt)}</div>` : ""}
      ${(a.kind === "web" || a.kind === "repo") && can("assets.write") ? `<button class="linkbtn appkey" data-act="appkey" type="button" title="Block attacks in your app wherever it is hosted, and report sign-ins and errors to Detective">${a.provider === "bashcloud" ? "Connect your app (SDK)" : "Protect your app (Guard)"}</button>` : ""}
      <div class="actions">${!can("assets.write") || a.kind === "host" ? "" : unverified ? `<button data-act="verify">Verify ownership</button>` : `<button data-act="scan">Scan now</button>`}${a.lastScanAt ? `<button data-act="view">Report</button>` : ""}</div>
    </div>`;
  }

  function wireAssets() {
    const form = document.getElementById("addForm"), kindSel = form.kind;
    form.onsubmit = async (e) => {
      e.preventDefault(); const err = document.getElementById("addErr"); err.textContent = "";
      const name = form.name.value.trim(), kind = kindSel.value, target = form.target.value.trim();
      if (!name || !target) { err.textContent = "Give it a name and a target."; return; }
      const auth = await authorizeScan(kind, target);
      if (!auth) return;
      try {
        const { asset } = await api("/api/assets", { method: "POST", body: { name, kind, target, authorized: true, departmentId: form.department?.value || null } });
        form.reset(); await refresh(); renderView(); scanAsset(asset.id, { preauth: true, auth });
      } catch (ex) { err.textContent = ex.message; }
    };
    document.getElementById("grid").onclick = (e) => {
      const card = e.target.closest(".card"); if (!card) return;
      const id = card.dataset.id, act = e.target.dataset.act;
      if (act === "scan") scanAsset(id);
      else if (act === "verify") { const a = ASSETS.find((x) => x.id === id); if (a) openVerify(a, () => renderView()); }
      else if (act === "view") openReport(id); else if (act === "del") removeAsset(id); else if (act === "mon") toggleMonitor(id);
      else if (act === "appkey") openAppKey(id);
    };
  }

  /** A key for the app, shown once, with what to put in it: the Guard (blocking) and the SDK (reporting). */
  async function openAppKey(id) {
    const a = ASSETS.find((x) => x.id === id); if (!a) return;
    let cur = {}; try { cur = await api(`/api/v1/assets/${id}/app-key`); } catch {}
    let gd = null; if (cur.exists) { try { gd = await api(`/api/v1/assets/${id}/guard`); } catch {} }
    const guardList = gd ? `<h3 class="fh3">Guard: who is locked out</h3><p class="faint small">${gd.blocked24h} attack${gd.blocked24h === 1 ? "" : "s"} blocked in the last 24 hours.</p>${gd.blocked.length ? `<table class="tbl"><thead><tr><th>Who</th><th>Locked out</th><th>Since</th><th></th></tr></thead><tbody>${gd.blocked.map((b) => `<tr><td>${esc(b.what)}</td><td>${b.until ? `until ${new Date(b.until).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })}` : "for good"}</td><td>${timeAgo(b.since)}</td><td><button class="ghost small" data-unblock="${esc(b.id)}" type="button">Lift</button></td></tr>`).join("")}</tbody></table>` : `<p class="faint small">Nobody is locked out.</p>`}
      <h3 class="fh3">Attack log</h3>
      ${(gd.recent || []).length ? `<p class="faint small">Every attack the Guard stopped in your app: when, from which network address, what it was, and what happened to the attacker.</p><div class="tblwrap"><table class="tbl attacklog"><thead><tr><th>When</th><th>Network address</th><th>Attack</th><th>Where</th><th>Result</th></tr></thead><tbody>${gd.recent.map((e) => `<tr class="${e.locked ? "lockedrow" : ""}"><td>${new Date(e.at).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" })}</td><td class="mono">${esc(e.ip || "unknown")}</td><td>${esc(e.rule || e.kind || "Attack")}</td><td class="mono">${esc(`${e.method || ""} ${e.path || ""}`.trim())}</td><td>${e.locked ? "<b>Locked out</b>" : e.strike >= 2 ? "Final warning" : `Warning ${e.strike || 1} of 3`}</td></tr>`).join("")}</tbody></table></div>
        <p class="faint small">A network address can be shared by many people on the same mobile network, so lock-outs use the browser and the account, not the address alone.</p>` : `<p class="faint small">No attacks yet. When someone tries one, it shows here within seconds.</p>`}` : "";
    const d = drawer(`<h2 style="padding-right:36px">Protect ${esc(a.name)}</h2>
      <p><b>Hosted on Vercel, Railway, Render or your own server?</b> Add Lucent Shield Guard to your app. It blocks SQL injection, script injection, command injection, path traversal and requests for secret files before your code sees them. The first and second attack get a warning; the third locks that browser, session and phone out of your app, across every copy of it, and can switch the attacker's account off. Blocks never rely on a shared network address alone.</p>
      <p class="faint small">Apps on Bash Cloud already have all of this without adding anything. The same key also lets the SDK report sign-ins, refused requests and errors to Detective. Nothing your visitors type is ever sent to Lucent Shield.${cur.exists ? ` A key already exists${cur.lastUsedAt ? `, last used ${timeAgo(cur.lastUsedAt)}` : ", not used yet"}: making a new one stops the old one.` : ""}</p>
      <div class="arow2"><button class="btn small" id="mkKey" type="button">${cur.exists ? "Make a new key" : "Make a key"}</button>${cur.exists ? `<button class="ghost small" id="rmKey" type="button">Delete the key</button>` : ""}</div>
      <div id="keyOut"></div>${guardList}`);
    d.querySelectorAll("[data-unblock]").forEach((b) => { b.onclick = async () => {
      if (!confirm("Lift this lock-out? Only do this if you know it was a real visitor.")) return;
      try { await api(`/api/v1/assets/${id}/guard/unblock`, { method: "POST", body: { id: b.dataset.unblock } }); b.closest("tr").remove(); } catch (ex) { alert(ex.message); }
    }; });
    d.querySelector("#mkKey").onclick = async () => {
      try {
        const r = await api(`/api/v1/assets/${id}/app-key`, { method: "POST" });
        d.querySelector("#keyOut").innerHTML = `<div class="pnl verdict">${ic("key", 18)}<div><b>Copy this key now.</b> It is shown only once. Put it in your app's environment as LUCENT_APP_KEY.</div></div>
          <pre class="cmd" id="kKey">${esc(r.key)}</pre><button class="ghost small" data-copy="kKey" type="button">Copy</button>
          <h3 class="fh3">Add it to your app</h3>
          <div class="langs" role="tablist">${[["guardNext", "Block attacks: Next.js"], ["guardExpress", "Block attacks: Express"], ["paste", "Paste guard"], ["node", "Report: Node.js"], ["python", "Python"], ["go", "Go"], ["java", "Java"]].map(([k, n], i) => `<button class="ghost small${i ? "" : " on"}" role="tab" aria-selected="${!i}" data-lang="${k}" type="button">${n}</button>`).join("")}</div>
          <pre class="cmd" id="kCode">${esc(r.guardNext)}</pre><button class="ghost small" data-copy="kCode" type="button">Copy</button>`;
        d.querySelector("#mkKey").remove();
        d.querySelectorAll("[data-lang]").forEach((b) => { b.onclick = () => { d.querySelectorAll("[data-lang]").forEach((x) => { x.classList.toggle("on", x === b); x.setAttribute("aria-selected", String(x === b)); }); d.querySelector("#kCode").textContent = r[b.dataset.lang] || ""; }; });
        d.querySelectorAll("[data-copy]").forEach((b) => { b.onclick = async () => { try { await navigator.clipboard.writeText(d.querySelector("#" + b.dataset.copy).textContent); b.textContent = "Copied"; } catch { b.textContent = "Select and copy"; } }; });
      } catch (ex) { alert(ex.message); }
    };
    const rm = d.querySelector("#rmKey");
    if (rm) rm.onclick = async () => { if (!confirm("Delete the key? The app stops reporting until you make a new one.")) return; try { await api(`/api/v1/assets/${id}/app-key`, { method: "DELETE" }); d.close(); } catch (ex) { alert(ex.message); } };
  }

  function cardEl(id) { return document.querySelector(`.card[data-id="${id}"]`); }
  function setCard(id) { const a = ASSETS.find((x) => x.id === id), el = cardEl(id); if (a && el) el.outerHTML = cardHtml(a); }

  async function scanAsset(id, opts = {}) {
    const a0 = ASSETS.find((x) => x.id === id); if (!a0) return;
    // A website must prove ownership before it can be scanned.
    if (a0.kind === "web" && !a0.verified) { openVerify(a0, () => scanAsset(id, opts)); return; }
    let auth = opts.auth;
    if (!opts.preauth) { auth = await authorizeScan(a0.kind, a0.target); if (!auth) return; }
    const el = cardEl(id);
    if (el) { el.className = "card s-scanning scan-sweep"; const s = el.querySelector(".state"); if (s) s.textContent = "Scanning…"; }
    if (VIEW === "dashboard") { const hs = document.querySelector(".herolock"); if (hs) hs.className = "herolock scanning"; }
    try {
      const { asset } = await scanApi(id, auth, a0.kind);
      ASSETS = ASSETS.map((a) => (a.id === id ? { ...a, ...asset } : a));
      await refreshCounts();
      if (VIEW === "assets") setCard(id); else renderView();
    } catch { if (el) el.querySelector(".state").textContent = "Scan failed"; }
  }

  async function toggleMonitor(id) {
    const a = ASSETS.find((x) => x.id === id); if (!a) return;
    if (!a.monitor) { VIEW = "dashboard"; FOCUS = id; shell(); renderView(); protect(a); return; }
    const ok = await confirmBox({ title: "Pause monitoring", body: `<p>Lucent Shield will stop checking <b>${esc(a.name)}</b> until you monitor it again.</p>`, go: "Pause monitoring" });
    if (!ok) return;
    try { const { asset } = await api(`/api/assets/${id}/monitor`, { method: "POST", body: { on: false } }); ASSETS = ASSETS.map((x) => (x.id === id ? { ...x, ...asset } : x)); setCard(id); refreshQuiet(); } catch {}
  }

  async function removeAsset(id) {
    const a = ASSETS.find((x) => x.id === id);
    const ok = await confirmBox({ title: "Remove " + (a?.name || "asset"), body: "<p>Its scan results and monitoring will be removed. The authorization records are kept.</p>", go: "Remove" });
    if (!ok) return;
    await api(`/api/assets/${id}`, { method: "DELETE" }); if (FOCUS === id) FOCUS = null; await refresh(); renderView();
  }

  async function openReport(id) {
    const { asset } = await api(`/api/assets/${id}`);
    const f = asset.findings || [];
    const body = f.length ? f.map((x) => `<div class="finding"><div class="fh"><span class="sev ${x.severity}">${x.severity}</span>${x.exploited ? `<span class="exploited" title="On CISA's list of flaws attackers are actively using">Attacked now</span>` : ""}<span class="ft">${esc(x.title.replace(/^Being attacked now: /, ""))}</span></div>${x.location ? `<div class="loc">${esc(x.location)}${x.line ? ":" + x.line : ""}</div>` : ""}${x.evidence ? `<pre>${esc(x.evidence)}</pre>` : ""}<div class="detail">${esc(x.detail)}</div><div class="fix"><b>How to fix:</b> ${esc(x.remediation)}</div></div>`).join("")
      : `<div class="clean-note">No issues in the last scan. The padlock is green. Keep scanning after changes.</div>`;
    const base = `/api/assets/${asset.id}/report`;
    const dl = asset.lastScanAt ? `<div class="repbar"><a class="btn" href="${base}?view=1" target="_blank" rel="noopener">${ic("reports", 16)} Full assessment report (PDF)</a>
      <a class="ghost" href="${base}?format=html">HTML</a><a class="ghost" href="${base}?format=md">Markdown</a><a class="ghost" href="${base}?format=json">JSON</a></div>` : "";
    drawer(`<h2>${esc(asset.name)}</h2><div class="sub">${esc(asset.target)} · scanned ${asset.lastScanAt ? new Date(asset.lastScanAt).toLocaleString() : "never"}</div>${dl}${body}`);
  }

  async function openAlerts() {
    const { alerts } = await api("/api/alerts"); await api("/api/alerts/read-all", { method: "POST" }).catch(() => {});
    ALERTS = alerts; setBell(0);
    const body = alerts.length ? alerts.map((a) => `<div class="alert ${a.type}"><div>${esc(a.message)}</div><div class="awhen">${new Date(a.at).toLocaleString()}</div></div>`).join("") : `<div class="clean-note">No alerts yet. When a watched asset changes, it shows here.</div>`;
    drawer(`<h2>Alerts</h2><div class="sub">Changes to your watched assets, newest first.</div>${body}`);
  }

  function drawer(html) {
    const bg = document.createElement("div"); bg.className = "drawer-bg";
    const d = document.createElement("div"); d.className = "drawer";
    d.setAttribute("role", "dialog"); d.setAttribute("aria-modal", "true");
    d.innerHTML = `<button class="x" aria-label="Close">✕</button>${html}`;
    const opener = document.activeElement;
    document.body.append(bg, d);
    // Escape closes it, and focus goes back where it was.
    const onKey = (e) => { if (e.key === "Escape" && document.body.lastElementChild === d) { e.stopPropagation(); close(); } };
    const close = () => { bg.remove(); d.remove(); document.removeEventListener("keydown", onKey, true); if (opener && opener.isConnected) opener.focus?.(); };
    document.addEventListener("keydown", onKey, true);
    bg.onclick = close; d.querySelector(".x").onclick = close;
    d.querySelector(".x").focus();
    d.close = close;
    return d;
  }

  // ---------- reports / settings ----------
  function reportsView() {
    const act = buildActivity();
    return `<div class="pnl" style="max-width:720px">
      <div class="ph"><h3>${ic("reports", 16)} Activity & alerts</h3><button class="all" id="clearBell">Mark read</button></div>
      ${act.length ? act.map((e) => `<div class="row"><span class="dotline" style="background:${e.color}"></span><div class="rt"><div class="t">${esc(e.text)}</div><div class="s">${new Date(e.when).toLocaleString()}</div></div></div>`).join("") : `<div class="empty">Nothing yet. Scans and alerts will appear here.</div>`}
    </div>`;
  }

  function settingsView() {
    const watching = ASSETS.filter((a) => a.monitor).length;
    const two = ME?.twoStep;
    return `<div class="set">
      <div class="kv"><span class="k">Account</span><span>${esc(ME?.name || "")} · ${esc(ME?.email || "")}</span></div>
      ${PLAN && PLAN.code !== "admin" ? `<div class="kv"><span class="k">Plan</span><span>${esc(planLine())} <button class="ghost small" id="seePlans" type="button">See plans</button></span></div>` : ""}
      <div class="kv"><span class="k">Monitored assets</span><b>${watching} of ${ASSETS.length}</b></div>
      ${ADMIN ? `<div class="kv"><span class="k">Auto re-scan</span><span>On the server schedule (<code>LUCENT_SCAN_INTERVAL_MIN</code>)</span></div>
      <div class="kv"><span class="k">Alerts webhook</span><span>Set <code>LUCENT_ALERT_WEBHOOK</code> to also send to Slack/Discord</span></div>` : ""}
      <div class="kv"><span class="k">Guided video</span>${watchBtn("watchSet", "Watch how it works")}</div>
      <div class="kv"><span class="k">For companies</span><span><button class="ghost small" id="watchCo" type="button">Company video</button> <a class="ghost small" href="/companies" target="_blank" rel="noopener">Company guide</a></span></div>
      <div class="kv"><span class="k">Signed in</span><button class="btn" id="logout" style="padding:7px 14px">Log out</button></div>
    </div>
    <div class="set twostep" id="twoStep">
      <div class="ts-head"><div><h3>Two-step login</h3>
        <p>${two ? `On. Logging in needs your password and a code from your authenticator app. ${ME.recoveryLeft} recovery ${ME.recoveryLeft === 1 ? "code" : "codes"} left.` : "Protect your account with a code from an authenticator app (Google Authenticator, Microsoft Authenticator, Authy) as well as your password."}</p></div>
        <span class="tag ${two ? "secure" : "at_risk"}">${two ? "On" : "Off"}</span></div>
      <div id="tsBody">${two
        ? `<button class="btn ghost-btn" id="tsOffStart" type="button">Move to a new phone</button>`
        : `<button class="btn" id="tsStart" type="button">Turn on two-step login</button>`}</div>
    </div>
    <div class="set twostep" id="pkSet">
      <div class="ts-head"><div><h3>Passkeys</h3>
        <p>Log in with your fingerprint, face or device PIN instead of typing a password and code. A passkey only works on Lucent Shield's real address, so a fake login page cannot steal it, and it counts as two-step login.</p></div>
        <span class="tag ${(ME?.passkeys || []).length ? "secure" : "at_risk"}">${(ME?.passkeys || []).length ? `${ME.passkeys.length} added` : "None yet"}</span></div>
      ${(ME?.passkeys || []).map((x) => `<div class="kv"><span class="k">${esc(x.name)}</span><span>Added ${new Date(x.createdAt).toLocaleDateString()}${x.lastUsedAt ? `, last used ${new Date(x.lastUsedAt).toLocaleDateString()}` : ", not used yet"} <button class="ghost small" type="button" data-pk-del="${esc(x.id)}">Remove</button></span></div>`).join("")}
      ${window.Passkey && window.Passkey.supported() ? `<form id="pkAdd" class="tsform wide">
        <label class="lf">Name<input name="name" maxlength="60" placeholder="For example: My phone"></label>
        ${(two || (ME?.passkeys || []).length) ? (ME?.passwordless ? (two ? `<label class="lf">Code from your authenticator app<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required></label>` : "") : `<label class="lf">Your password<input type="password" name="password" autocomplete="current-password" required></label>`) : ""}
        <button class="btn" type="submit">Add a passkey</button><div class="err" id="pkErr" role="alert"></div></form>`
        : `<p class="hint">This browser cannot make passkeys. Open Lucent Shield on your phone or in an up-to-date browser to add one.</p>`}
    </div>
    <div class="set danger">
      <div class="ts-head"><div><h3>Delete account</h3>
        <p>Permanently deletes your account, your assets, their scan results, alerts and activity. Records that you authorised each scan are kept, as the law requires. This cannot be undone.</p></div></div>
      <button class="btn danger-btn" id="delAcct" type="button">Delete my account</button>
    </div>`;
  }

  function qrSvg(text) {
    const m = globalThis.lucentQR.matrix(text), n = m.length + 8;
    let d = "";
    m.forEach((row, r) => row.forEach((v, c) => { if (v) d += `M${c + 4} ${r + 4}h1v1h-1z`; }));
    return `<svg class="qr" viewBox="0 0 ${n} ${n}" role="img" aria-label="QR code for your authenticator app"><rect width="${n}" height="${n}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
  }

  function wireSettings() {
    const b = document.getElementById("logout");
    if (b) b.onclick = async () => { if (polling) clearInterval(polling); await api("/api/logout", { method: "POST" }); boot(); };
    const w = document.getElementById("watchSet"); if (w) w.onclick = watchGuide;
    const wc = document.getElementById("watchCo"); if (wc) wc.onclick = () => window.LucentTour && window.LucentTour.open({ company: true });
    const sp = document.getElementById("seePlans"); if (sp) sp.onclick = openPlans;
    const da = document.getElementById("delAcct"); if (da) da.onclick = deleteAccount;
    // Passkeys
    document.querySelectorAll("[data-pk-del]").forEach((b) => b.onclick = async () => {
      if (!confirm("Remove this passkey? That device will no longer log you in.")) return;
      try { const r = await api(`/api/account/passkeys/${encodeURIComponent(b.dataset.pkDel)}`, { method: "DELETE" }); ME = r.user; renderView(); } catch (ex) { alert(ex.message); }
    });
    const pkf = document.getElementById("pkAdd");
    if (pkf) pkf.onsubmit = async (e) => {
      e.preventDefault();
      const er = document.getElementById("pkErr"); er.textContent = "";
      const btn = pkf.querySelector("button[type=submit]"); btn.disabled = true;
      try {
        const o = await api("/api/account/passkeys/options", { method: "POST", body: { password: pkf.password?.value || "", code: pkf.code?.value || "" } });
        const credential = await window.Passkey.create(o.options);
        const r = await api("/api/account/passkeys", { method: "POST", body: { credential, name: pkf.name.value } });
        ME = r.user; renderView();
      } catch (ex) { er.textContent = ex.message; btn.disabled = false; }
    };
    const body = document.getElementById("tsBody");
    const err = () => `<div class="err" id="tsErr" role="alert"></div>`;
    const fail = (ex) => { const e = document.getElementById("tsErr"); if (e) e.textContent = ex.message; };
    const done = (u) => { ME = u; renderView(); };

    const start = document.getElementById("tsStart");
    if (start) start.onclick = () => {
      body.innerHTML = `<form id="tsPw" class="tsform"><label class="lf">Confirm your password<input type="password" name="password" autocomplete="current-password" required></label>
        <button class="btn" type="submit">Continue</button>${err()}</form>`;
      const f = document.getElementById("tsPw"); f.password.focus();
      f.onsubmit = async (e) => {
        e.preventDefault();
        try {
          const r = await api("/api/account/2fa/start", { method: "POST", body: { password: f.password.value } });
          body.innerHTML = `<div class="tssetup">
            <div class="qrbox">${qrSvg(r.uri)}</div>
            <div><ol class="steps"><li>Open your authenticator app and add an account.</li><li>Scan this QR code. If you can't scan, type this key instead:<div class="key"><code>${esc(r.secret.replace(/(.{4})/g, "$1 ").trim())}</code></div></li><li>Enter the 6-digit code the app shows.</li></ol>
            <form id="tsCode" class="tsform"><label class="lf">Code from the app<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required></label>
            <button class="btn" type="submit">Turn on</button>${err()}</form></div></div>`;
          const c = document.getElementById("tsCode"); c.code.focus();
          c.onsubmit = async (e2) => {
            e2.preventDefault();
            try {
              const x = await api("/api/account/2fa/enable", { method: "POST", body: { code: c.code.value } });
              ME = x.user;
              const head = document.querySelector("#twoStep .ts-head");
              if (head) { head.querySelector(".tag").className = "tag secure"; head.querySelector(".tag").textContent = "On"; head.querySelector("p").textContent = "On. Logging in needs your password and a code from your authenticator app."; }
              body.innerHTML = `<div class="recovery"><p><b>Two-step login is on.</b> Save these recovery codes somewhere safe, like a password manager or on paper. Each one works once, if you lose your phone. They will not be shown again.</p>
                <div class="codes">${x.recoveryCodes.map((k) => `<code>${esc(k)}</code>`).join("")}</div>
                <button class="btn" id="tsSaved" type="button">I have saved them</button></div>`;
              document.getElementById("tsSaved").onclick = () => done(ME);
            } catch (ex) { fail(ex); }
          };
        } catch (ex) { fail(ex); }
      };
    };

    const off = document.getElementById("tsOffStart");
    if (off) off.onclick = () => {
      body.innerHTML = `<form id="tsOff" class="tsform"><p class="warn">You will scan a new QR code with your new phone straight after this.</p>
        ${ME?.passwordless ? "" : `<label class="lf">Your password<input type="password" name="password" autocomplete="current-password" required></label>`}
        <label class="lf">Code from your authenticator app<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required></label>
        <button class="btn" type="submit">Continue</button>${err()}</form>`;
      const f = document.getElementById("tsOff"); (f.password || f.code).focus();
      f.onsubmit = async (e) => {
        e.preventDefault();
        try { const x = await api("/api/account/2fa/disable", { method: "POST", body: { password: f.password?.value || "", code: f.code.value } }); ME = x.user; boot(); }
        catch (ex) { fail(ex); }
      };
    };
  }

  // ---------- admin ----------
  function dur(sec) { const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60); return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`; }
  const yes = (on, good = true) => `<span class="tag ${on === good ? "secure" : "exposed"}">${on ? "On" : "Off"}</span>`;

  function EVENT_LABEL(l) {
    const t = { signup: ["Account created", "Sign-up refused"], login: ["Password accepted", "Refused"], code: ["Logged in with code", "Wrong code"], recovery: ["Used a recovery code", "Wrong recovery code"], "2fa-on": ["Two-step turned on", ""], "2fa-off": ["Two-step turned off", ""], deleted: ["Account deleted", ""], "2fa-reset-by-admin": ["Two-step reset by admin", ""], "deleted-by-admin": ["Deleted by admin", ""] }[l.event] || ["Logged in", "Refused"];
    return l.ok ? t[0] : t[1];
  }

  // Support and abuse reports: reset two-step, switch an account off or on, or delete it.
  // The admin acts on the account only; what the person scanned stays private.
  async function accountAction(id, email, act) {
    const who = `<b>${esc(email)}</b>`;
    const reasonField = (ph) => `<label class="lf">Reason (recorded in the ledger)<input id="uaReason" maxlength="300" placeholder="${esc(ph)}"></label>`;
    const box = {
      "reset-2fa": { title: "Reset two-step login", body: `<p>Removes the authenticator from ${who}. They log in with their password and set it up again. Only do this after confirming it is really them, for example by email from that address.</p>${reasonField("For example: lost their phone, confirmed by email")}<label class="chk2"><input type="checkbox" id="cbAuth"><span>I have confirmed this request comes from the account owner.</span></label>`, go: "Reset two-step", needCheck: true },
      disable: { title: "Switch this account off", body: `<p>${who} is signed out and cannot sign in, and their monitoring pauses. Nothing is deleted, and you can switch it back on.</p>${reasonField("For example: report of scanning sites they do not own")}`, go: "Switch off" },
      enable: { title: "Switch this account on", body: `<p>${who} can sign in again. Their monitoring stays paused until they turn it back on.</p>${reasonField("For example: report checked, no problem found")}`, go: "Switch on" },
      delete: { title: "Delete this account", body: `<p>Deletes ${who} and everything in their personal workspace. This cannot be undone. The ledger keeps its record.</p><label class="lf">Type the email address to confirm<input id="uaConfirm" maxlength="254" autocomplete="off"></label>`, go: "Delete account" },
    }[act];
    if (!box) return;
    if (!(await confirmBox(box))) return;
    // confirmBox keeps the text field's value: the reason, or for delete the typed email
    const reason = act === "delete" ? "" : LAST_INPUT;
    const confirmText = act === "delete" ? LAST_INPUT : "";
    if (act === "disable" && !reason.trim()) return alert("Give a reason: it is recorded in the ledger.");
    try {
      const r = await api(`/api/admin/users/${id}/${act}`, { method: "POST", body: { reason, confirm: act === "delete" ? confirmText : undefined } });
      alert(r.message || "Done.");
    } catch (ex) { alert(ex.message); }
    loadAdmin();
  }

  async function reviewOwnership(id, approve) {
    let reason = "";
    if (!approve) {
      const ok = await confirmBox({ title: "Decline this request", body: `<label class="lf">Reason the customer will see<input id="cbReason" maxlength="300" placeholder="For example: we could not reach you"></label>`, go: "Decline" });
      if (!ok) return;
    } else {
      const ok = await confirmBox({ title: "Approve ownership", body: `<p>Only approve if you have seen real proof that this customer owns or runs the website. Your approval is recorded.</p><label class="chk2"><input type="checkbox" id="cbAuth"><span>I have checked the proof myself.</span></label>`, go: "Approve", needCheck: true });
      if (!ok) return;
    }
    reason = approve ? "" : LAST_INPUT;
    try { await api(`/api/admin/verify/${id}`, { method: "POST", body: { approve, reason } }); } catch (ex) { alert(ex.message); }
    loadAdmin();
  }

  // The key Azure and Google Cloud use to check Lucent Shield's tokens.
  async function loadKeyBox(el) {
    const box = el.querySelector("#keyBox");
    if (!box) return;
    let k;
    try { k = await api("/api/admin/oidc"); } catch { return; }
    if (!k.issuer) { box.innerHTML = ""; return; }
    const when = (t) => t ? new Date(t).toLocaleString() : "";
    box.innerHTML = `<div class="pnl adm-block"><div class="ph"><h3>${ic("key", 16)} Key for clouds without secrets</h3></div>
      <p class="adm-note">Azure and Google Cloud check Lucent Shield's sign-in tokens against this key, published at ${esc(k.issuer)}/.well-known/jwks.json. Replace it every few months, or at once if you think it leaked.</p>
      <div class="kv"><span class="k">Signing now</span><span class="mono">${esc(k.current.kid)}</span></div>
      ${k.current.since ? `<div class="kv"><span class="k">Since</span><span>${when(k.current.since)}</span></div>` : ""}
      ${k.next ? `<div class="kv"><span class="k">New key, published</span><span class="mono">${esc(k.next.kid)}</span></div><div class="kv"><span class="k">Starts signing</span><span>${when(k.next.activeAt)}</span></div>` : ""}
      ${k.previous ? `<div class="kv"><span class="k">Old key, still published</span><span class="mono">${esc(k.previous.kid)}</span></div>` : ""}
      ${k.source === "environment" ? `<p class="adm-note">This key is set in LUCENT_OIDC_KEY. To replace it, put the new key there and the old one in LUCENT_OIDC_PREVIOUS_KEY for an hour.</p>`
        : `<div class="arow2">${k.next ? "" : `<button class="btn small" data-rot="later" type="button">Replace the key</button>`}<button class="ghost small" data-rot="now" type="button">Replace at once (key leaked)</button></div>
      <p class="adm-note">Replacing publishes the new key first and starts using it an hour later, so no cloud check fails. At once switches now and stops publishing the old key; cloud checks may fail for up to an hour until each cloud fetches the new key.</p>`}
    </div>`;
    box.querySelectorAll("[data-rot]").forEach((b) => { b.onclick = async () => {
      const now = b.dataset.rot === "now";
      if (!confirm(now ? "Replace the key at once? Cloud checks may fail for up to an hour." : "Publish a new key now and start using it in an hour?")) return;
      try { await api("/api/admin/oidc/rotate", { method: "POST", body: { atOnce: now } }); loadKeyBox(el); } catch (ex) { alert(ex.message); }
    }; });
  }

  async function loadAdmin() {
    const el = document.getElementById("view");
    let d;
    try { d = await api("/api/admin/overview"); }
    catch (ex) { if (VIEW === "admin") el.innerHTML = `<div class="empty">${esc(ex.message)}</div>`; return; }
    if (VIEW !== "admin") return;
    // Keep the Admin menu count in step with the requests on this page.
    const waiting = d.verifyRequests?.length || 0;
    if (waiting !== BADGES.admin) {
      BADGES.admin = waiting;
      const a = document.querySelector('.nav a[data-view="admin"]');
      a?.querySelector(".navbadge")?.remove();
      if (a && waiting) a.insertAdjacentHTML("beforeend", `<span class="navbadge" title="Ownership requests waiting for you">${waiting}</span>`);
    }
    const t = d.totals, sys = d.system, st = sys.settings;
    const stat = (cls, icon, label, n, sub, subcls = "") => `<div class="stat"><div class="si ${cls}">${ic(icon, 20)}</div><div><div class="l">${label}</div><div class="n">${n}</div><div class="sub ${subcls}">${sub}</div></div></div>`;
    const open = t.severity.critical + t.severity.high;
    const warnings = [];
    if (!ME?.twoStep) warnings.push("Your admin account has no two-step login. Turn it on in Settings: it is the strongest protection against a stolen password.");
    if (!st.signupsOpen) warnings.push("New sign-ups are closed (LUCENT_SIGNUPS=closed). Only existing accounts can log in.");
    if (!st.httpsCookies) warnings.push("The login cookie is not marked Secure. Set TRUST_PROXY=1 when serving over HTTPS.");
    if (st.internalTargetsAllowed && !st.sovereign) warnings.push("Internal network targets are allowed (LUCENT_ALLOW_INTERNAL=1). Only an installation on your own network that assesses your internal systems should do this.");
    if (d.ledger && !d.ledger.ok) warnings.push(`The Trust Ledger failed its integrity check: ${d.ledger.problem} Keep your exported copies and investigate.`);
    if (d.bashcloud?.state === "error") warnings.push(`Bash Cloud link not working: ${d.bashcloud.lastError}`);
    if (!st.ledgerKeyFromEnv) warnings.push("The Trust Ledger signing key is a file in the data directory. For stronger protection, set LUCENT_LEDGER_KEY as a secret variable instead.");
    if (t.failedLogins24h >= 5) warnings.push(`${t.failedLogins24h} failed sign-ins in the last 24 hours. Someone may be guessing the password.`);

    el.innerHTML = `
      <div class="stats">
        ${stat("blue", "assets", "Accounts", t.users, `${t.assets} ${t.assets === 1 ? "asset" : "assets"}: ${t.byKind.repo} code, ${t.byKind.web} sites, ${t.byKind.artifact} forensic`)}
        ${stat("red", "alert", "Critical and high", open, open ? "Open across all assets" : "None open", open ? "bad" : "ok")}
        ${stat("violet", "radar", "Scans run", t.scans, `${t.monitored} ${t.monitored === 1 ? "asset" : "assets"} monitored`)}
        ${stat(t.failedLogins24h ? "red" : "green", "key", "Failed sign-ins", t.failedLogins24h, "in the last 24 hours", t.failedLogins24h ? "bad" : "ok")}
      </div>
      ${warnings.length ? `<div class="pnl adm-warn">${warnings.map((w) => `<div class="row"><span class="dotline" style="background:var(--amber)"></span><div class="rt"><div class="t">${esc(w)}</div></div></div>`).join("")}</div>` : ""}
      ${d.verifyRequests?.length ? `<div class="pnl adm-block adm-vr"><div class="ph"><h3>${ic("globe", 16)} Ownership requests (${d.verifyRequests.length})</h3></div>
        <p class="adm-note">These customers asked a person to confirm they own a website. Contact them, and approve only once you have seen real proof: them logged in to the site's hosting or domain account, or a reply from the site's official email.</p>
        ${d.verifyRequests.map((r) => `<div class="vr" data-id="${r.id}"><div class="vrt"><b>${esc(r.name)}</b> <span class="mono">${esc(r.target)}</span><div>${esc(r.owner || "")} · contact: <b>${esc(r.contact)}</b> · ${timeAgo(r.at)}</div><p>${esc(r.note)}</p></div>
          <div class="vra"><button class="ghost small" data-vr="decline">Decline</button><button class="btn small" data-vr="approve">Approve</button></div></div>`).join("")}</div>` : ""}
      <div class="adm-cols">
        <div class="pnl">
          <div class="ph"><h3>${ic("shield", 16)} Authorization audit</h3><a class="all" href="/api/admin/audit.json" download>Download</a></div>
          <p class="adm-note">Every scan is recorded here with who confirmed it, from where, and when. Forensic scans carry their legal reference.</p>
          ${d.authorizations.length ? `<div class="adm-table"><table><thead><tr><th>When</th><th>Asset</th><th>By</th><th>Type</th><th>From</th><th>Reference</th></tr></thead><tbody>
            ${d.authorizations.slice(0, 60).map((a) => `<tr><td>${new Date(a.at).toLocaleString()}</td><td title="${esc(a.target)}">${esc(a.name)}</td><td>${esc(a.email || "")}</td><td>${esc(KIND_LABEL[a.kind] || a.kind)}</td><td class="mono">${esc(a.ip)}</td><td>${esc(a.reference || "")}</td></tr>`).join("")}
          </tbody></table></div>` : `<div class="empty">No scans authorized yet.</div>`}
        </div>
        <div class="pnl">
          <div class="ph"><h3>${ic("key", 16)} Sign-ins</h3></div>
          ${d.logins.length ? `<div class="adm-table"><table><thead><tr><th>When</th><th>Email</th><th>From</th><th>Result</th></tr></thead><tbody>
            ${d.logins.slice(0, 40).map((l) => `<tr><td>${new Date(l.at).toLocaleString()}</td><td>${esc(l.email || "")}</td><td class="mono">${esc(l.ip)}</td><td><span class="tag ${l.ok ? "secure" : "exposed"}">${EVENT_LABEL(l)}</span></td></tr>`).join("")}
          </tbody></table></div>` : `<div class="empty">No sign-ins recorded yet.</div>`}
        </div>
      </div>
      <div class="pnl adm-block">
        <div class="ph"><h3>${ic("key", 16)} Accounts</h3></div>
        ${d.users.length ? `<div class="adm-table"><table><thead><tr><th>Name</th><th>Email</th><th>Created</th><th>Last login</th><th>Two-step</th><th>Organisations</th><th>Bash Cloud</th><th>Scans</th><th>Status</th><th>Actions</th></tr></thead><tbody>
          ${d.users.map((u) => `<tr><td><b>${esc(u.name)}</b>${u.admin ? ` <span class="tag secure">Admin</span>` : ""}</td><td>${esc(u.email)}</td><td>${new Date(u.createdAt).toLocaleDateString()}</td><td>${u.lastLoginAt ? timeAgo(u.lastLoginAt) : "never"}</td><td>${u.twoStep ? "On" : "Off"}</td><td>${u.orgs}</td><td>${u.bashCloud ? "Linked" : ""}${u.passwordless ? " (signs in through it)" : ""}</td><td>${u.scans || 0}</td><td>${u.disabled ? `<span class="tag exposed" title="${esc(u.disabled.reason)}">Switched off</span>` : `<span class="tag secure">Active</span>`}</td><td class="uacts">${u.admin ? "" : `${u.twoStep ? `<button class="ghost small" data-ua="reset-2fa" data-uid="${u.id}" data-email="${esc(u.email)}">Reset two-step</button>` : ""}${u.disabled ? `<button class="ghost small" data-ua="enable" data-uid="${u.id}" data-email="${esc(u.email)}">Switch on</button>` : `<button class="ghost small" data-ua="disable" data-uid="${u.id}" data-email="${esc(u.email)}">Switch off</button>`}<button class="ghost small danger" data-ua="delete" data-uid="${u.id}" data-email="${esc(u.email)}">Delete</button>`}</td></tr>`).join("")}
        </tbody></table></div>` : `<div class="empty">No accounts yet.</div>`}
      </div>
      <div class="pnl adm-block">
        <div class="ph"><h3>${ic("assets", 16)} Organisations and plans</h3></div>
        <p class="adm-note">Online payments switch plans on by themselves. Use this for bank transfers and agreements: switch an edition on once payment has arrived. The server works out the price (Bash Cloud discount included) and records it in the Trust Ledger.</p>
        ${d.orgs.length ? `<div class="adm-table"><table><thead><tr><th>Organisation</th><th>Kind</th><th>Members</th><th>Assets</th><th>Plan</th><th>Set after payment</th></tr></thead><tbody>
          ${d.orgs.map((o) => `<tr data-org="${esc(o.id)}"><td><b>${esc(o.name)}</b>${o.bashCloud ? `<div class="sub">Bash Cloud customer</div>` : ""}</td><td>${o.kind === "team" ? "Team" : "Personal"}</td><td>${o.members}</td><td>${o.assets}</td>
            <td>${esc(o.planName)}${o.planEnds ? `<div class="sub">until ${new Date(o.planEnds).toLocaleDateString()}</div>` : ""}</td>
            <td><div class="setplan"><select data-plan><option value="community">Community</option>${d.editions.map((e) => `<option value="${e.code}">${esc(e.name)}</option>`).join("")}</select><select data-cycle><option value="monthly">Monthly</option><option value="annual">Yearly</option></select><select data-periods>${[1, 2, 3, 6, 12].map((m) => `<option value="${m}">×${m}</option>`).join("")}</select><button class="btn small" data-setplan type="button">Save</button></div></td></tr>`).join("")}
        </tbody></table></div>` : `<div class="empty">No organisations yet.</div>`}
      </div>
      <div class="pnl adm-block">
        <div class="ph"><h3>${ic("assets", 16)} All assets</h3></div>
        ${d.assets.length ? `<div class="adm-table"><table><thead><tr><th>Asset</th><th>Owner</th><th>Type</th><th>State</th><th>Open issues</th><th>Ownership</th><th>Monitor</th><th>Last scan</th></tr></thead><tbody>
          ${d.assets.map((a) => `<tr><td><b>${esc(a.name)}</b><div class="mono sub">${esc(a.target)}</div></td><td>${esc(a.owner || "")}</td><td>${esc(KIND_LABEL[a.kind])}</td><td><span class="tag ${esc(a.shield)}">${esc(STATE_LABEL[a.shield])}</span></td>
            <td>${SEVERITY_ORDER.slice(0, 4).filter((s) => a.counts?.[s]).map((s) => `<span class="sev ${s}">${a.counts[s]} ${s}</span>`).join(" ") || "None"}</td>
            <td>${a.kind === "web" ? (a.verified ? `<span class="tag secure">Verified</span>` : `<span class="tag at_risk">Not verified</span>`) : "Not needed"}</td>
            <td>${a.monitor ? "On" : "Off"}</td><td>${timeAgo(a.lastScanAt)}</td></tr>`).join("")}
        </tbody></table></div>` : `<div class="empty">No assets yet.</div>`}
      </div>
      <div class="adm-cols">
        <div class="set">
          <div class="kv"><span class="k">Version</span><b>${esc(sys.version)}</b></div>
          <div class="kv"><span class="k">Running for</span><span>${dur(sys.uptimeSec)}</span></div>
          <div class="kv"><span class="k">Memory in use</span><span>${sys.memoryMb} MB</span></div>
          <div class="kv"><span class="k">Signed-in sessions</span><span>${sys.activeSessions}</span></div>
          <div class="kv"><span class="k">Node.js</span><span>${esc(sys.node)}</span></div>
          <div class="kv"><span class="k">Database</span><span>${esc(sys.database)}</span></div>
          <div class="kv"><span class="k">Trust Ledger</span><span>${d.ledger.ok ? `Intact: ${d.ledger.entries} entries, ${d.ledger.checkpoints} signed checkpoints` : "Integrity problem"}</span></div>
          <div class="kv"><span class="k">Bash Cloud link</span><span>${esc({ connected: "Connected", error: "Not working", "not-configured": "Not set up" }[d.bashcloud.state])}</span></div>
        </div>
        <div class="set">
          <div class="kv"><span class="k">New sign-ups</span>${yes(st.signupsOpen)}</div>
          <div class="kv"><span class="k">Secure cookies (HTTPS)</span>${yes(st.httpsCookies)}</div>
          <div class="kv"><span class="k">Private GitHub access</span>${yes(st.githubToken)}</div>
          <div class="kv"><span class="k">Slack or Discord alerts</span>${yes(st.alertWebhook)}</div>
          <div class="kv"><span class="k">Internal targets allowed</span>${yes(st.internalTargetsAllowed, false)}</div>
          <div class="kv"><span class="k">Sovereign mode (no outside calls)</span><span class="tag ${st.sovereign ? "secure" : "new"}">${st.sovereign ? "On" : "Off"}</span></div>
        </div>
      </div>
      <div id="keyBox"></div>
      <div class="pnl adm-block"><div class="ph"><h3>${ic("globe", 16)} Where this installation connects</h3></div>
        <div class="adm-table"><table><thead><tr><th>What</th><th>Destination</th><th>Why</th><th>State</th></tr></thead><tbody>
        ${sys.outbound.map((o) => `<tr><td><b>${esc(o.name)}</b></td><td>${esc(o.destination)}${o.state === "on" && o.outside ? ` <span class="tag at_risk">Outside service</span>` : ""}</td><td>${esc(o.purpose)}</td><td><span class="tag ${o.state === "on" ? "secure" : "new"}">${o.state === "on" ? "On" : "Off"}</span></td></tr>`).join("")}
        </tbody></table></div>
        <p class="adm-note">Lucent Shield sends no usage data anywhere. ${st.sovereign ? "Sovereign mode is on: site icons are off, and dependency advisories are checked only against an internal mirror if one is set." : "Set LUCENT_SOVEREIGN=1 to switch off the calls Lucent Shield makes on its own (site icons, and the public advisory database unless LUCENT_OSV_URL points at your own mirror)."}</p></div>`;
    el.querySelectorAll("[data-setplan]").forEach((b) => { b.onclick = async () => {
      const row = b.closest("tr");
      const plan = row.querySelector("[data-plan]").value, cycle = row.querySelector("[data-cycle]").value, periods = Number(row.querySelector("[data-periods]").value);
      const name = row.children[0].querySelector("b").textContent;
      const ok = await confirmBox({ title: "Change plan", body: `<p>Set <b>${esc(name)}</b> to <b>${esc(plan)}</b>${plan === "community" ? "" : `, ${cycle === "annual" ? `${periods} ${periods === 1 ? "year" : "years"}` : `${periods} ${periods === 1 ? "month" : "months"}`}`}? Do this only after their payment has arrived.</p>`, go: "Set plan" });
      if (!ok) return;
      try { await api("/api/admin/plan", { method: "POST", body: { orgId: row.dataset.org, plan, cycle, periods } }); } catch (ex) { alert(ex.message); }
      loadAdmin();
    }; });
    el.querySelectorAll("[data-vr]").forEach((b) => { b.onclick = () => reviewOwnership(b.closest(".vr").dataset.id, b.dataset.vr === "approve"); });
    el.querySelectorAll("[data-ua]").forEach((b) => { b.onclick = () => accountAction(b.dataset.uid, b.dataset.email, b.dataset.ua); });
    loadKeyBox(el);
  }

  // ---------- data ----------
  async function refresh() {
    const d = await api("/api/assets"); ASSETS = d.assets; TOTAL_SCANS = d.totalScans || 0; setBell(d.unread || 0); setPlan(d.plan);
    try { ALERTS = (await api("/api/alerts")).alerts; } catch {}
    try { EVENTS = (await api("/api/activity")).events; } catch {}
  }
  /** Refreshes data and the panels around the hero without restarting its animation. */
  async function refreshQuiet() {
    try { await refresh(); } catch { return; }
    if (VIEW !== "dashboard") return;
    // Swap only the numbers and the lists, so the hero keeps its log on screen.
    const tmp = document.createElement("div"); tmp.innerHTML = dashboardView();
    for (const sel of [".stats", ".cols"]) { const now = document.querySelector(`#view ${sel}`), next = tmp.querySelector(sel); if (now && next) now.replaceWith(next); }
  }
  async function refreshCounts() { try { const d = await api("/api/assets"); TOTAL_SCANS = d.totalScans || 0; setBell(d.unread || 0); setPlan(d.plan); } catch {} }

  async function poll() {
    if (SEQ || document.querySelector(".drawer")) return;
    let d; try { d = await api("/api/assets"); } catch { return; }
    const key = (list) => JSON.stringify(list.map((a) => [a.id, a.shield, a.counts, a.monitor, a.verified, a.lastScanAt, (a.live?.issues || []).map((i) => i.id + i.level), a.live?.ok]));
    const changed = key(d.assets) !== key(ASSETS);
    ASSETS = d.assets; TOTAL_SCANS = d.totalScans || 0; setBell(d.unread || 0); setPlan(d.plan);
    if (changed) { try { ALERTS = (await api("/api/alerts")).alerts; EVENTS = (await api("/api/activity")).events; } catch {} renderView(); }
  }

  // ---------- login ----------
  let BASHCLOUD = null; // Bash Cloud's address, when this Lucent Shield is linked to it
  // The brand side of the log in and sign up pages: the logo, the turning shield, and what Lucent Shield does.
  const EMBLEM = `<div class="emblem" aria-hidden="true"><div class="sweep"></div><div class="orb o1"><i></i></div><div class="orb o2"><i></i></div><div class="halo"></div><img src="/logo-mark.png" alt=""></div>`;
  function authFrame(inner) {
    return `<div class="login">
      <aside class="brandside">
        <img class="wordmark" src="/logo-full.png" alt="Lucent Shield">
        <div class="pitch">
          ${EMBLEM}
          <h2>Find what attackers can see, before they do.</h2>
          <p>Lucent Shield scans the code and websites you own, explains every weakness in plain words, and shows you exactly how to fix it.</p>
          <ul class="points">
            <li>${ic("check", 16)}Scans code, websites and cloud accounts you own or may test</li>
            <li>${ic("check", 16)}Step-by-step fixes, and reports you can share</li>
            <li>${ic("check", 16)}Monitoring, and Shield protection for sites on Bash Cloud</li>
          </ul>
          <p class="honest">No shield stops every attack: as software improves, so do the ways to break it. Lucent Shield finds weaknesses early, blocks the attacks it recognises, and remembers who tried.</p>
        </div>
        <div class="by">A Bash Lucent product</div>
      </aside>
      <main class="formside"><div class="box">${inner}</div></main>
    </div>`;
  }
  /**
   * "Continue with Bash Cloud" shows only to people who came from Bash Cloud (a link from it, or
   * an address with ?from=bashcloud). Someone who found Lucent Shield by itself signs up with email.
   */
  function fromBashCloud() {
    try {
      const q = new URLSearchParams(location.search);
      if (q.get("from") === "bashcloud" || location.pathname.startsWith("/sso/bashcloud")) { sessionStorage.setItem("ls-from-bc", "1"); return true; }
      if (sessionStorage.getItem("ls-from-bc") === "1") return true;
      const ref = document.referrer ? new URL(document.referrer).origin : "";
      if (ref && BASHCLOUD && ref === new URL(BASHCLOUD).origin) { sessionStorage.setItem("ls-from-bc", "1"); return true; }
    } catch { /* storage or a bad address: just not shown */ }
    return false;
  }
  function loginView(signupsOpen = true, mode = "login", link = null) {
    const signup = mode === "signup";
    root.innerHTML = authFrame(`
      <div class="pill"><span class="d"></span>Protected access</div>
      <h1>${signup ? "Create your account" : "Log in to Lucent Shield"}</h1>
      <p>${signup ? "Scan the code and websites you own, and see exactly how to fix what is exposed." : "Welcome back. Log in to see your assets."}</p>
      ${link ? `<div class="pnl note-pnl">${ic("server", 16)}<div>You already have a Lucent Shield account with <b>${esc(link.email)}</b>. Log in once to link it to your Bash Cloud account. After that, Bash Cloud signs you in.</div></div>` : ""}
      ${BASHCLOUD && !link && fromBashCloud() ? `<a class="bcbtn" href="${esc(BASHCLOUD)}/?to=lucent-shield"><img src="/bashcloud-mark.svg" alt="">Continue with Bash Cloud</a>
        <div class="bcnote">Hosting on Bash Cloud? Use your Bash Cloud account: no new password.</div>
        <div class="or"><span>or ${signup ? "create an account with email" : "log in with email"}</span></div>` : ""}
      <form id="authForm" novalidate>
        ${signup ? `<label class="lf">Name<input name="name" autocomplete="name" maxlength="80" required></label>` : ""}
        <label class="lf">Email<input type="email" name="email" autocomplete="email" maxlength="254" required></label>
        <label class="lf">Password<input type="password" name="password" autocomplete="${signup ? "new-password" : "current-password"}" minlength="${signup ? 10 : 1}" maxlength="200" required></label>
        ${signup ? `<div class="hint">At least 10 characters.</div><label class="agree"><input type="checkbox" name="agree" required><span>I agree to the <a href="/terms" target="_blank">Terms</a> and will only scan what I own or am authorised to test.</span></label>` : ""}
        <button class="btn" type="submit">${signup ? "Create account" : "Log in"}</button><div class="err" id="loginErr" role="alert"></div>
      </form>
      ${!signup && window.Passkey && window.Passkey.supported() ? `<div class="orline"><span>or</span></div><button class="btn ghost-btn pkbtn" type="button" id="pkLogin">${window.Passkey.iconMarkup}Log in with fingerprint or face</button><div class="err" id="pkLoginErr" role="alert"></div>` : ""}
      ${signup ? `<div class="switch">Already have an account? <button type="button" id="authSwitch">Log in</button></div>`
        : signupsOpen ? `<div class="switch">New to Lucent Shield? <button type="button" id="authSwitch">Create an account</button></div>` : ""}
      <div class="watchrow">${watchBtn("watchLogin", "Watch how Lucent Shield works")}</div>
      ${SHIELDED ? `<div class="selfshield login-ss">${ic("shield", 14)} This page is shielded by Lucent Shield on Bash Cloud</div>` : ""}
      <div class="foot"><a href="/companies">For companies</a><a href="/about">About</a><a href="/terms">Terms</a><a href="/privacy">Privacy</a></div>
      <div class="cap">Created by Bash Lucent · © 2026</div>`);
    document.getElementById("watchLogin").onclick = watchGuide;
    const pkl = document.getElementById("pkLogin");
    if (pkl) pkl.onclick = () => passkeyLogin(pkl, document.getElementById("pkLoginErr"), null);
    const f = document.getElementById("authForm");
    (f.name || f.email).focus();
    const sw = document.getElementById("authSwitch");
    if (sw) sw.onclick = () => loginView(signupsOpen, signup ? "login" : "signup");
    f.onsubmit = async (e) => {
      e.preventDefault();
      const err = document.getElementById("loginErr"); err.textContent = "";
      const body = { email: f.email.value.trim(), password: f.password.value };
      if (signup) {
        body.name = f.name.value.trim();
        if (!body.name) return void (err.textContent = "Enter your name.");
        if (body.password.length < 10) return void (err.textContent = "Use a password of at least 10 characters.");
        if (!f.agree.checked) return void (err.textContent = "Please agree to the Terms to continue.");
      }
      if (!body.email || !body.password) return void (err.textContent = "Enter your email and password.");
      const btn = f.querySelector("button[type=submit]"); btn.disabled = true;
      try {
        const r = await api(signup ? "/api/signup" : "/api/login", { method: "POST", body });
        if (signup) SHOW_TOUR = true; // a new account gets the guided video once
        if (r.needCode) codeView(r.ticket, signupsOpen, r.methods); else boot();
      }
      catch (ex) { err.textContent = ex.message; btn.disabled = false; }
    };
  }

  /** Logs in with a passkey: the device checks a fingerprint, face or PIN. With a ticket, as the second step. */
  async function passkeyLogin(btn, errEl, ticket) {
    errEl.textContent = ""; btn.disabled = true;
    try {
      const o = await api("/api/login/passkey/options", { method: "POST", body: ticket ? { ticket } : {} });
      const credential = await window.Passkey.get(o.options);
      await api("/api/login/passkey", { method: "POST", body: ticket ? { ticket, credential } : { credential } });
      boot();
    } catch (ex) { errEl.textContent = ex.message; btn.disabled = false; }
  }

  // Second step of logging in, for accounts with two-step login (an app code, or a passkey).
  function codeView(ticket, signupsOpen, methods = { code: true, passkey: false }) {
    const pk = methods.passkey && window.Passkey && window.Passkey.supported();
    root.innerHTML = authFrame(`
      <div class="pill"><span class="d"></span>Two-step login</div>
      <h1>${pk && !methods.code ? "Confirm it is you" : "Enter your code"}</h1>
      ${pk ? `<p>Use your passkey: your fingerprint, face or device PIN.</p><button class="btn pkbtn" type="button" id="pkStep">${window.Passkey.iconMarkup}Use fingerprint or face</button><div class="err" id="pkStepErr" role="alert"></div>${methods.code ? `<div class="orline"><span>or a code</span></div>` : ""}` : ""}
      ${methods.code ? `<p>Open your authenticator app and enter the 6-digit code for Lucent Shield.</p>
      <form id="codeForm" novalidate>
        <label class="lf">Code<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="9" required></label>
        <button class="btn" type="submit">Log in</button><div class="err" id="loginErr" role="alert"></div>
      </form>
      <div class="switch">Lost your phone? Enter one of your recovery codes instead.</div>` : ""}
      <div class="switch"><button type="button" id="codeBack">Back to log in</button></div>`);
    document.getElementById("codeBack").onclick = () => loginView(signupsOpen);
    const ps = document.getElementById("pkStep");
    if (ps) ps.onclick = () => passkeyLogin(ps, document.getElementById("pkStepErr"), ticket);
    const f = document.getElementById("codeForm");
    if (!f) return;
    f.code.focus();
    f.onsubmit = async (e) => {
      e.preventDefault();
      const err = document.getElementById("loginErr"); err.textContent = "";
      const btn = f.querySelector("button[type=submit]"); btn.disabled = true;
      try { await api("/api/login/code", { method: "POST", body: { ticket, code: f.code.value.trim() } }); boot(); }
      catch (ex) {
        err.textContent = ex.message; btn.disabled = false; f.code.select();
        if (/log in again/i.test(ex.message)) setTimeout(() => loginView(signupsOpen), 1800);
      }
    };
  }

  // ---------- first thing after sign-up: the authenticator app ----------
  const PLAY = "https://play.google.com/store/apps/details?id=com.google.android.apps.authenticator2";
  const APPSTORE = "https://apps.apple.com/app/google-authenticator/id388497605";
  /** Asks for the password, the app code (if set up) and the word DELETE, then deletes the account. */
  function deleteAccount() {
    const bg = document.createElement("div"); bg.className = "drawer-bg";
    const m = document.createElement("div"); m.className = "authbox"; m.setAttribute("role", "dialog"); m.setAttribute("aria-modal", "true");
    m.innerHTML = `<div class="ah danger">${ic("alert", 20)} Delete your account</div>
      <p>This deletes <b>${esc(ME?.email || "")}</b>, all your assets and their results, for good.</p>
      <form id="delForm" class="tsform wide">
        ${ME?.passwordless ? "" : `<label class="lf">Your password<input type="password" name="password" autocomplete="current-password" required></label>`}
        ${ME?.twoStep ? `<label class="lf">Code from your authenticator app<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required></label>` : ""}
        <label class="lf">Type DELETE to confirm<input name="confirm" autocomplete="off" required></label>
        <div class="arow"><button class="ghost" type="button" id="delCancel">Cancel</button><button class="btn danger-btn" type="submit" id="delGo" disabled>Delete for good</button></div>
        <div class="err" id="delErr" role="alert"></div>
      </form>`;
    document.body.append(bg, m);
    const close = () => { bg.remove(); m.remove(); };
    bg.onclick = close; m.querySelector("#delCancel").onclick = close;
    const f = m.querySelector("#delForm"), go = m.querySelector("#delGo");
    f.password.focus();
    f.confirm.oninput = () => { go.disabled = f.confirm.value.trim() !== "DELETE"; };
    f.onsubmit = async (e) => {
      e.preventDefault(); go.disabled = true;
      try {
        await api("/api/account/delete", { method: "POST", body: { password: f.password?.value || "", code: f.code?.value || "", confirm: f.confirm.value.trim() } });
        close();
        if (polling) { clearInterval(polling); polling = null; }
        ME = null; ADMIN = false; ASSETS = []; ALERTS = []; EVENTS = []; FOCUS = null; VIEW = "overview";
        root.innerHTML = `<div class="login"><div class="box"><h1>Your account is deleted</h1><p>Everything that belonged to it has been removed. You can create a new account at any time.</p><button class="btn" id="delHome" type="button">Back to the start</button></div></div>`;
        document.getElementById("delHome").onclick = () => boot();
      } catch (ex) { m.querySelector("#delErr").textContent = ex.message; go.disabled = f.confirm.value.trim() !== "DELETE"; }
    };
  }

  async function setupTwoStepView() {
    if (polling) { clearInterval(polling); polling = null; }
    root.innerHTML = `<div class="login onboard"><div class="box wide">
      <div class="pill"><span class="d"></span>Step 2 of 2 · Secure your account</div>
      <h1>Turn on your authenticator</h1>
      <p>Every Lucent Shield account is protected by a code from your phone, as well as your password. Nobody who steals your password can get in without it. It takes two minutes.</p>
      ${window.Passkey && window.Passkey.supported() ? `<div class="pkquick"><b>Quicker: use a passkey.</b> Your phone or laptop checks your fingerprint, face or PIN instead of a code. <button class="btn pkbtn" type="button" id="onbPk">${window.Passkey.iconMarkup}Use fingerprint or face</button><div class="err" id="onbPkErr" role="alert"></div></div>
      <p class="hint">Or set up an authenticator app:</p>` : ""}
      <ol class="onb">
        <li><b>Install Google Authenticator on your phone</b><span>It's free.</span>
          <div class="stores"><a class="store" href="${PLAY}" target="_blank" rel="noopener">Android: Google Play Store</a><a class="store" href="${APPSTORE}" target="_blank" rel="noopener">iPhone: App Store</a></div></li>
        <li><b>Open it and tap the + button</b><span>Then choose <b>Scan a QR code</b>.</span></li>
        <li><b>Point your phone's camera at this code</b>
          <div class="onbqr" id="onbQr"><div class="empty">Preparing your code…</div></div></li>
        <li><b>Type the 6-digit code the app shows for Lucent Shield</b><span>It changes every 30 seconds. Use the newest one.</span>
          <form id="onbForm" class="onbform"><input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="123 456" aria-label="6-digit code" required><button class="btn" type="submit">Activate</button></form>
          <div class="err" id="onbErr" role="alert"></div></li>
      </ol>
      <div class="switch"><button type="button" id="onbOut">Log out</button> · <button type="button" id="onbDel">Delete this account instead</button></div>
    </div></div>`;
    document.getElementById("onbDel").onclick = deleteAccount;
    const onbPk = document.getElementById("onbPk");
    if (onbPk) onbPk.onclick = async () => {
      const er = document.getElementById("onbPkErr"); er.textContent = ""; onbPk.disabled = true;
      try {
        const o = await api("/api/account/passkeys/options", { method: "POST", body: {} });
        const credential = await window.Passkey.create(o.options);
        const r = await api("/api/account/passkeys", { method: "POST", body: { credential, name: "My first passkey" } });
        ME = r.user;
        root.querySelector(".box").innerHTML = `<div class="pill"><span class="d"></span>Account secured</div>
          <h1>Your account is protected</h1>
          <p>From now on you log in with your fingerprint, face or device PIN. Add a second passkey on another device in Settings, so losing one phone never locks you out.</p>
          <button class="btn" id="onbDone" type="button">Continue</button>`;
        document.getElementById("onbDone").onclick = () => boot();
      } catch (ex) { er.textContent = ex.message; onbPk.disabled = false; }
    };
    document.getElementById("onbOut").onclick = async () => { await api("/api/logout", { method: "POST" }).catch(() => {}); boot(); };
    const qr = document.getElementById("onbQr");
    try {
      const r = await api("/api/account/2fa/start", { method: "POST", body: {} });
      qr.innerHTML = `<div class="qrbox">${qrSvg(r.uri)}</div><div class="manual">Can't scan it? In the app choose <b>Enter a setup key</b>, name it Lucent Shield, and type:<div class="key"><code>${esc(r.secret.replace(/(.{4})/g, "$1 ").trim())}</code></div></div>`;
    } catch (ex) { qr.innerHTML = `<div class="err">${esc(ex.message)}</div>`; }
    const f = document.getElementById("onbForm");
    f.onsubmit = async (e) => {
      e.preventDefault();
      const err = document.getElementById("onbErr"); err.textContent = "";
      const btn = f.querySelector("button"); btn.disabled = true;
      try {
        const x = await api("/api/account/2fa/enable", { method: "POST", body: { code: f.code.value } });
        ME = x.user;
        root.querySelector(".box").innerHTML = `<div class="pill"><span class="d"></span>Account secured</div>
          <h1>Save your recovery codes</h1>
          <p>If you ever lose your phone, each of these codes lets you log in once instead of the app code. Write them down or save them in a safe place. They will not be shown again.</p>
          <div class="codes">${x.recoveryCodes.map((k) => `<code>${esc(k)}</code>`).join("")}</div>
          <button class="btn" id="onbDone" type="button">I have saved them. Continue</button>`;
        document.getElementById("onbDone").onclick = () => boot();
      } catch (ex) { err.textContent = ex.message; btn.disabled = false; f.code.select(); }
    };
  }

  async function start() {
    await refresh();
    shell(); renderView();
    if (SHOW_TOUR) { SHOW_TOUR = false; setTimeout(watchGuide, 600); }
    paystackReturn();
    if (polling) clearInterval(polling);
    polling = setInterval(poll, 5000);
    // The "checked N seconds ago" line counts up between polls.
    setInterval(() => { const el = document.getElementById("liveline"); const a = focusAsset(); if (el && a) el.textContent = liveLineText(a); }, 1000);
  }

  /** Back from Paystack: ask the server, which asks Paystack, whether the payment went through. */
  async function paystackReturn() {
    const q = new URLSearchParams(location.search);
    const ref = q.get("reference") || q.get("trxref");
    if (q.get("paystack") !== "1" || !ref) return;
    history.replaceState(null, "", "/");
    let pay = null, err = "";
    try { pay = (await api("/api/v1/billing/verify", { method: "POST", body: { reference: ref } })).payment; } catch (ex) { err = ex.message; }
    await refreshCounts();
    const name = pay ? (PLAN?.editions.find((e) => e.code === pay.edition)?.name || pay.edition) : "";
    const body = pay?.status === "success" ? `<div class="pnl verdict">${ic("shield", 18)}<div><b>Payment received. ${esc(name)} is on${pay.planUntil ? ` until ${new Date(pay.planUntil).toLocaleDateString()}` : ""}.</b> A record is in your Trust Ledger.</div></div>`
      : pay?.status === "failed" ? `<p><b>The payment did not go through.</b> Nothing was charged by Lucent Shield. You can try again from Plans.</p>`
      : pay?.status === "mismatch" ? `<p><b>Paystack reported a different amount from the one asked for</b>, so the plan was not switched on. Contact the Lucent Shield team with reference <span class="mono">${esc(ref)}</span>.</p>`
      : `<p><b>Paystack has not confirmed this payment yet.</b> If you paid, your plan switches on by itself within a few minutes. ${err ? esc(err) : ""}</p>`;
    drawer(`<h2>Payment</h2>${body}<div class="arow2"><button class="btn small" type="button" id="seePlans">See your plan</button></div>`).querySelector("#seePlans").onclick = () => openPlans();
  }

  const ctxNow = () => ({ org: ORG, role: ROLE, perms: PERMS, depts: DEPTS });
  /** Reloads who is signed in and their organisation, then shows a page. */
  async function reloadAll(view) {
    if (view) VIEW = view;
    if (polling) { clearInterval(polling); polling = null; }
    boot();
  }
  const W = window.LucentWorkspace({ api, esc, ic, timeAgo, confirmBox, root, drawer, lastInput: () => LAST_INPUT, reloadAll, openPlans, isAdmin: () => ADMIN });
  /** Moves to a page. */
  function go(view) { if (VIEW === "overview" && view !== "overview") O.leave(); VIEW = view; shell(); renderView(); window.scrollTo({ top: 0 }); }
  function setBadges(b) {
    const changed = b.findings !== BADGES.findings || b.incidents !== BADGES.incidents;
    BADGES = { ...b, admin: BADGES.admin };
    if (!changed) return;
    for (const [v, n] of Object.entries(b)) {
      const a = document.querySelector(`.nav a[data-view="${v}"]`); if (!a) continue;
      a.querySelector(".navbadge")?.remove();
      if (n) a.insertAdjacentHTML("beforeend", `<span class="navbadge">${n > 99 ? "99+" : n}</span>`);
    }
  }
  /** A search result: open the page it belongs to, then the item. */
  async function openResult(kind, id) {
    if (kind === "asset") { FOCUS = id; go("dashboard"); return; }
    if (kind === "finding") { go("findings"); setTimeout(() => W.openFinding(id, ctxNow(), () => go("findings")), 300); return; }
    if (kind === "incident") {
      go("incidents");
      try { const m = await api("/api/v1/incidents/metrics"); W.openIncident(id, ctxNow(), m.classes, () => go("incidents")); } catch (ex) { alert(ex.message); }
    }
  }
  const O = window.LucentOverview({ api, esc, ic, timeAgo, go, setBadges, openResult, currentView: () => VIEW });

  async function boot() {
    try {
      // Arriving from Bash Cloud: the signed message is in the address fragment.
      const t = location.pathname === "/sso/bashcloud" && new URLSearchParams(location.hash.slice(1)).get("t");
      if (location.pathname === "/sso/bashcloud" && !t) history.replaceState(null, "", "/");
      if (t) {
        const r = await W.sso(t);
        if (r.failed) return;
      }
      const a = await api("/api/auth");
      ME = a.user; ADMIN = !!a.user?.admin; SHIELDED = !!a.shielded;
      BADGES.admin = ADMIN ? a.adminPending || 0 : 0; // ownership requests waiting for the team
      ORG = a.org || null; ROLE = a.role || null; PERMS = a.permissions || []; ORGS = a.orgs || []; INVITES = a.invites || []; DEPTS = a.departments || null; APP_VERSION = a.version || "";
      if (!ADMIN && VIEW === "admin") VIEW = "overview";
      BASHCLOUD = a.bashcloud || null;
      if (!a.authed) loginView(a.signups, a.link ? "login" : "login", a.link);
      else if (a.twoStepRequired && !a.user.twoStep && !(a.user.passkeys || []).length) setupTwoStepView();
      else if (a.pendingApp) W.protectView(a.pendingApp, (assetId) => { if (assetId) FOCUS = assetId; VIEW = "dashboard"; start(); });
      else start();
    }
    catch { root.innerHTML = `<div class="boot">Could not reach the server.</div>`; }
  }
  boot();
})();
