"use strict";
// The Overview: the first page after signing in. Every figure comes from
// /api/v1/overview, which reads the organisation's own records. When there is
// nothing behind a figure yet, it shows a dash and says what would fill it.
window.LucentOverview = function (h) {
  const { api, esc, ic, timeAgo } = h;
  let globe = null, timer = null;

  const pct = (n) => (n === null || n === undefined ? "–" : `${Number.isInteger(n) ? n : n.toFixed(1)}%`);
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  const duration = (days) => {
    if (days === null || days === undefined) return "–";
    const mins = days * 1440;
    if (mins < 60) return `${Math.max(1, Math.round(mins))} min`;
    if (mins < 2880) return `${Math.round(mins / 60)} h`;
    return `${Math.round(days)} d`;
  };
  const clock = (iso) => new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  const shortTime = (iso) => new Date(iso).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  const until = (iso) => { const m = Math.round((Date.parse(iso) - Date.now()) / 60000); return m <= 1 ? "any minute now" : m < 60 ? `in ${m} min` : m < 2880 ? `in ${Math.round(m / 60)} h` : `in ${Math.round(m / 1440)} days`; };
  function nowLine() {
    const d = new Date();
    let zone = "";
    try { zone = new Intl.DateTimeFormat("en-GB", { timeZoneName: "short" }).formatToParts(d).find((p) => p.type === "timeZoneName")?.value || ""; } catch { /* none */ }
    if (zone === "GMT+1" && Intl.DateTimeFormat().resolvedOptions().timeZone === "Africa/Lagos") zone = "WAT";
    return `${d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })}, ${d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}${zone ? ` (${zone})` : ""}`;
  }

  const GROUPS = [
    ["bashcloud", "server", "Bash Cloud", "app", "apps", "integrations"],
    ["aws", "globe", "AWS", "account", "accounts", "integrations"],
    ["azure", "globe", "Azure", "subscription", "subscriptions", "integrations"],
    ["gcp", "globe", "Google Cloud", "project", "projects", "integrations"],
    ["servers", "server", "Servers", "server or cluster", "servers and clusters", "integrations"],
    ["websites", "globe", "Websites", "site", "sites", "assets"],
    ["code", "code", "Code", "repository", "repositories", "assets"],
  ];
  const SPOTS = ["g-tl", "g-tr", "g-ml", "g-mr", "g-bl", "g-br", "g-tc", "g-bc"];

  function tile(cls, icon, n, label, sub, view, subCls = "") {
    return `<button type="button" class="ov-tile ${cls}" data-go="${view}"><span class="ov-ti">${ic(icon, 22)}</span><span class="ov-tb"><b>${n}</b><span class="ov-tl">${label}</span><span class="ov-ts ${subCls}">${sub}</span></span></button>`;
  }

  function ring(percent, size = 132, stroke = 12, label = "") {
    const r = (size - stroke) / 2, c = 2 * Math.PI * r, p = percent === null ? 0 : Math.max(0, Math.min(100, percent));
    const color = percent === null ? "var(--faint)" : p >= 90 ? "var(--green)" : p >= 60 ? "var(--amber)" : "var(--red)";
    return `<svg class="ov-ring" viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" role="img" aria-label="${percent === null ? "No figure yet" : `${pct(percent)} ${label}`}">
      <circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="var(--line)" stroke-width="${stroke}"/>
      <circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="${color}" stroke-width="${stroke}" stroke-linecap="round" stroke-dasharray="${(c * p) / 100} ${c}" transform="rotate(-90 ${size / 2} ${size / 2})"/>
    </svg>`;
  }

  function render(el, d, ctx) {
    const first = (ctx.me?.name || ctx.me?.email || "").split(/[\s@]/)[0];
    const sev = d.findings.activeBySeverity;
    const crit = sev.critical || 0, high = sev.high || 0;
    const attention = crit + high + d.incidents.active + d.agents.silent;
    const sub = !d.assets.total ? "Nothing is connected yet. Start with a scan, or connect a cloud account or server."
      : attention ? `${plural(attention, "thing needs", "things need")} your attention.`
      : d.assets.health.unassessed === d.assets.total ? "Your assets are waiting for their first assessment."
      : "No serious problems are open right now.";
    const status = d.incidents.active ? ["bad", `${plural(d.incidents.active, "active incident", "active incidents")}`]
      : d.agents.silent ? ["warn", `${plural(d.agents.silent, "agent is", "agents are")} silent`]
      : crit ? ["warn", `${plural(crit, "critical finding", "critical findings")} open`]
      : ["ok", "No active incidents"];

    const groups = GROUPS.filter(([k]) => d.assets.groups[k]?.count);
    const regions = d.assets.groups.aws?.regions || [];
    const bars = [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]];
    const maxBar = Math.max(1, ...bars.map(([k]) => sev[k] || 0));
    const insight = (cls, icon, text) => `<li><span class="ov-ii ${cls}">${ic(icon, 15)}</span><span>${text}</span></li>`;

    el.innerHTML = `
      <div class="ov">
        <div class="ov-head">
          <div><h1>Welcome back${first ? `, ${esc(first)}` : ""}</h1><p>${sub}</p></div>
          <div class="ov-headr"><span class="ov-status ${status[0]}"><span class="dot"></span>${status[1]}</span><span class="ov-now" id="ovNow">${nowLine()}</span></div>
        </div>

        <div class="ov-tiles">
          ${tile("t-blue", "assets", d.assets.monitored, "Monitored assets", d.assets.addedLast7Days ? `+${d.assets.addedLast7Days} added this week` : `of ${plural(d.assets.total, "asset", "assets")}`, "assets")}
          ${tile("t-green", "shield", pct(d.posture?.percent ?? null), "Without serious problems", d.posture ? `of ${plural(d.posture.of, "assessed asset", "assessed assets")}` : "after the first assessment", "assets")}
          ${tile(crit ? "t-red" : "t-calm", "alert", crit, "Open critical findings", high ? `${high} high` : "none high", "findings", crit ? "bad" : "")}
          ${tile(d.incidents.active ? "t-red" : "t-violet", "radar", d.incidents.active, "Active incidents", d.incidents.attacksBlocked24h ? `${d.incidents.attacksBlocked24h} attacks blocked in 24 h` : "Detective is watching", "incidents")}
          ${tile("t-blue", "reports", duration(d.findings.meanDaysToFix), "Average time to fix", d.findings.meanDaysToFix === null ? "after the first confirmed fix" : `${d.findings.fixedLast30} fixed in 30 days`, "findings")}
          ${tile("t-gold", "check", pct(d.repairs.successPercent), "Repairs that worked", d.repairs.successPercent === null ? "no repairs yet" : `${d.repairs.succeeded} of ${d.repairs.succeeded + d.repairs.failed} in 90 days`, "remediation")}
        </div>

        <div class="ov-mid">
          <section class="pnl ov-globe" aria-label="Your infrastructure">
            <div class="ov-ph"><h3>${ic("globe", 17)} Your infrastructure</h3><span class="ov-live"><span class="dot"></span>Updates every 30 s</span></div>
            <ul class="ov-legend">
              <li><span class="lg healthy"></span>Healthy<b>${d.assets.health.healthy}</b></li>
              <li><span class="lg warning"></span>Needs attention<b>${d.assets.health.warning}</b></li>
              <li><span class="lg critical"></span>Serious<b>${d.assets.health.critical}</b></li>
              ${d.assets.health.unassessed ? `<li><span class="lg unassessed"></span>Not assessed<b>${d.assets.health.unassessed}</b></li>` : ""}
            </ul>
            <div class="ov-stage"><canvas id="ovGlobe" aria-hidden="true"></canvas>
              ${groups.map(([k, icon, name, one, many, view], i) => { const g = d.assets.groups[k]; const st = g.critical ? "critical" : g.warning ? "warning" : g.healthy ? "healthy" : "unassessed";
                return `<button type="button" class="ov-node ${SPOTS[i]}" data-go="${view}"><span class="ov-ni ${st}">${ic(icon, 18)}</span><span><b>${name}</b><small>${plural(g.count, one, many)}${g.critical ? `, ${g.critical} serious` : ""}</small></span></button>`; }).join("")}
              ${groups.length ? "" : `<div class="ov-empty"><b>Nothing connected yet</b><span>Scan a website or repository, connect an AWS account, or add a server.</span><div><button class="btn small" data-go="dashboard" type="button">Scan something</button><button class="ghost small" data-go="integrations" type="button">Connect</button></div></div>`}
            </div>
            <p class="ov-cap">${regions.length ? `Points mark the ${plural(regions.length, "AWS region", "AWS regions")} Lucent Shield checks; the white point is your time zone.` : "The white point is your time zone. AWS regions appear here once an account is connected."}</p>
          </section>

          <div class="ov-side">
            <section class="pnl ov-insights">
              <div class="ov-ph"><h3>${ic("shield", 17)} Security insights</h3><button class="linkbtn" data-go="findings" type="button">View findings</button></div>
              <div class="ov-ib">
                <div class="ov-ringwrap">${ring(d.posture?.percent ?? null)}<div class="ov-ringtext"><b>${pct(d.posture?.percent ?? null)}</b><span>${d.posture ? "without serious problems" : "not assessed yet"}</span></div></div>
                <ul class="ov-ilist">
                  ${d.assets.groups.bashcloud?.count ? insight(d.incidents.attacksBlocked24h ? "warn" : "ok", "shield", d.incidents.attacksBlocked24h ? `${d.incidents.attacksBlocked24h} attacks blocked in the last 24 hours` : "No attacks seen in the last 24 hours") : insight("muted", "shield", "Live attack blocking needs an app on Bash Cloud")}
                  ${insight(crit ? "bad" : "ok", "alert", crit ? `${plural(crit, "critical finding needs", "critical findings need")} attention` : "No critical findings open")}
                  ${insight("muted", "reports", d.scans.last ? `Last assessment ${timeAgo(d.scans.last)}` : "No assessment yet")}
                  ${insight("muted", "radar", d.scans.nextScheduled ? `Next monitoring check ${until(d.scans.nextScheduled)}` : "No monitoring check scheduled")}
                  ${d.agents.total ? insight(d.agents.silent ? "bad" : "ok", "server", d.agents.silent ? `${plural(d.agents.silent, "server agent is", "server agents are")} silent` : `${plural(d.agents.reporting, "server agent", "server agents")} reporting`) : ""}
                </ul>
              </div>
            </section>
            <section class="pnl ov-recent">
              <div class="ov-ph"><h3>${ic("reports", 17)} Recent activity</h3><button class="linkbtn" data-go="reports" type="button">View all</button></div>
              <ul class="ov-rlist">${d.activity.slice(0, 5).map((e) => `<li><span class="ov-dot ${e.level}"></span><span class="t">${esc(e.text)}</span><time datetime="${esc(e.at)}">${shortTime(e.at)}</time></li>`).join("") || `<li class="faint">Nothing has happened yet.</li>`}</ul>
            </section>
          </div>
        </div>

        <div class="ov-low">
          <section class="pnl ov-bars">
            <div class="ov-ph"><h3>${ic("alert", 17)} Open findings by severity</h3><button class="linkbtn" data-go="findings" type="button">View all</button></div>
            ${d.findings.active ? `<div class="ov-chart" role="img" aria-label="${bars.map(([k, l]) => `${l}: ${sev[k] || 0}`).join(", ")}">${bars.map(([k, l]) => `<div class="ov-bar" title="${l}: ${sev[k] || 0} open"><span class="v">${sev[k] || 0}</span><span class="b sev-${k}" style="height:${Math.max(3, ((sev[k] || 0) / maxBar) * 100)}%"></span><span class="l">${l}</span></div>`).join("")}</div>`
              : `<div class="ov-none">${ic("check", 22)}<b>No open findings</b><span>${d.assets.total ? "Every assessment so far came back without problems to track." : "Findings appear here after the first assessment."}</span></div>`}
          </section>
          <section class="pnl ov-feed">
            <div class="ov-ph"><h3>${ic("radar", 17)} Live feed</h3><button class="linkbtn" data-go="${d.ledger ? "ledger" : "reports"}" type="button">${d.ledger ? "Trust Ledger" : "Activity"}</button></div>
            <ol class="ov-log">${d.feed.slice(0, 6).map((e) => `<li><span class="ov-dot ${e.level}"></span><time>${clock(e.at)}</time><span class="lv ${e.level}">${e.level === "warn" ? "WARN" : e.level === "success" ? "OK" : "INFO"}</span><span class="t">${esc(e.text)}</span></li>`).join("") || `<li class="faint">Deployments, attacks, crashes and assessments appear here as they happen.</li>`}</ol>
          </section>
          <section class="pnl ov-comp">
            <div class="ov-ph"><h3>${ic("check", 17)} Compliance evidence</h3>${d.compliance ? `<button class="linkbtn" data-go="compliance" type="button">Open</button>` : ""}</div>
            ${d.compliance ? `<div class="ov-fw">${d.compliance.map((c) => { const p = c.total ? Math.round((c.met / c.total) * 100) : 0; return `<button type="button" class="ov-fwi" data-go="compliance" title="${esc(c.name)}: evidence supports ${c.met} of ${c.total} controls, ${c.gap} gaps">${ring(p, 54, 6, "of controls supported")}<b>${esc(c.name.replace("ISO/IEC ", "ISO ").replace("NIST Cybersecurity Framework", "NIST CSF").replace("Nigeria Data Protection Act", "NDPA"))}</b><span>${c.met} of ${c.total}</span></button>`; }).join("")}</div>
              <p class="ov-cnote">${ic("key", 14)} ${d.ledger ? `Trust Ledger: ${d.ledger.entries.toLocaleString()} entries${d.ledger.lastVerified ? `, checked ${timeAgo(d.ledger.lastVerified.at)}` : ", not checked yet"}` : "Controls supported by evidence. Not an audit or certification."}</p>`
              : `<p class="faint">Compliance covers the whole organisation. Your access is limited to your departments.</p>`}
          </section>
        </div>
      </div>`;

    if (globe) globe.stop();
    const cv = el.querySelector("#ovGlobe");
    if (cv && window.LucentGlobe) globe = window.LucentGlobe.mount(cv, { regions });
    el.querySelectorAll("[data-go]").forEach((b) => { b.onclick = () => h.go(b.dataset.go); });
  }

  async function view(el, ctx) {
    if (timer) clearInterval(timer);
    el.innerHTML = `<div class="empty">Loading the overview…</div>`;
    const load = async () => {
      let d;
      try { d = await api("/api/v1/overview"); } catch (ex) { if (!el.isConnected) return stop(); el.innerHTML = `<div class="empty">${esc(ex.message)}</div>`; return; }
      if (!el.isConnected || !el.querySelector(".ov, .empty")) return stop();
      h.setBadges({ findings: (d.findings.activeBySeverity.critical || 0) + (d.findings.activeBySeverity.high || 0), incidents: d.incidents.active });
      render(el, d, ctx);
    };
    const stop = () => { clearInterval(timer); timer = null; if (globe) { globe.stop(); globe = null; } };
    await load();
    timer = setInterval(() => { if (h.currentView() !== "overview") return stop(); if (!document.hidden) load(); }, 30_000);
  }
  function leave() { if (timer) clearInterval(timer); timer = null; if (globe) { globe.stop(); globe = null; } }

  /* ---------------- search (Ctrl+K) ---------------- */
  function searchBox() {
    return `<div class="ov-search" role="search"><span class="ic">${ic("search", 16)}</span><input id="ovSearch" type="search" placeholder="Search assets, findings and incidents" aria-label="Search assets, findings and incidents" autocomplete="off"><kbd>Ctrl K</kbd><div class="ov-results" id="ovResults" hidden></div></div>`;
  }
  function wireSearch() {
    const input = document.getElementById("ovSearch"), box = document.getElementById("ovResults");
    if (!input) return;
    let seq = 0, debounce = 0;
    const close = () => { box.hidden = true; };
    const show = (r, q) => {
      const sec = (title, items, row) => items.length ? `<div class="sr-h">${title}</div>${items.map(row).join("")}` : "";
      const html = sec("Assets", r.assets, (a) => `<button type="button" data-kind="asset" data-id="${esc(a.id)}"><b>${esc(a.name)}</b><small>${esc(a.target)}</small></button>`)
        + sec("Findings", r.findings, (f) => `<button type="button" data-kind="finding" data-id="${esc(f.id)}"><span class="sev ${f.severity}">${f.severity}</span><b>${esc(f.title)}</b><small>${esc(f.assetName)}</small></button>`)
        + sec("Incidents", r.incidents, (i) => `<button type="button" data-kind="incident" data-id="${esc(i.id)}"><span class="sev ${i.severity}">${i.severity}</span><b>${esc(i.title)}</b><small>${esc(i.assetName)}</small></button>`);
      box.innerHTML = html || `<div class="sr-none">Nothing matches "${esc(q)}".</div>`;
      box.hidden = false;
      box.querySelectorAll("[data-kind]").forEach((b) => { b.onclick = () => { close(); input.value = ""; h.openResult(b.dataset.kind, b.dataset.id); }; });
    };
    input.oninput = () => {
      clearTimeout(debounce);
      const q = input.value.trim();
      if (q.length < 2) return close();
      debounce = setTimeout(async () => { const mine = ++seq; try { const r = await api(`/api/v1/search?q=${encodeURIComponent(q)}`); if (mine === seq) show(r, q); } catch { /* ignore */ } }, 200);
    };
    input.onkeydown = (e) => {
      if (e.key === "Escape") { close(); input.blur(); }
      if (e.key === "ArrowDown") { e.preventDefault(); box.querySelector("button")?.focus(); }
    };
    box.onkeydown = (e) => {
      const items = [...box.querySelectorAll("button")], i = items.indexOf(document.activeElement);
      if (e.key === "ArrowDown") { e.preventDefault(); items[Math.min(items.length - 1, i + 1)]?.focus(); }
      if (e.key === "ArrowUp") { e.preventDefault(); i <= 0 ? input.focus() : items[i - 1].focus(); }
      if (e.key === "Escape") { close(); input.focus(); }
    };
    document.addEventListener("click", (e) => { if (!e.target.closest(".ov-search")) close(); });
  }
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { const i = document.getElementById("ovSearch"); if (i) { e.preventDefault(); i.focus(); i.select(); } }
  });

  /** The trial or plan, for the bottom of the side bar. */
  function planCard(p, daysLeft) {
    if (!p || p.code === "admin") return "";
    if (p.code === "trial") {
      const total = p.trialDays ? (p.bashCloud ? p.trialDays.bashcloud : p.trialDays.external) : 14;
      const left = daysLeft(p.endsAt), used = Math.max(0, Math.min(100, ((total - left) / total) * 100));
      return `<div class="side-plan"><div class="sp-t">${ic("shield", 18)}<div><b>${p.bashCloud ? "Bash Cloud customer" : "Free trial"}</b><span>${total}-day trial active</span></div></div>
        <div class="sp-bar" role="progressbar" aria-valuemin="0" aria-valuemax="${total}" aria-valuenow="${total - left}" aria-label="Trial used"><span style="width:${used}%"></span></div>
        <div class="sp-left">${left} ${left === 1 ? "day" : "days"} left</div><button class="sp-btn" id="sidePlans" type="button">See plans</button></div>`;
    }
    return `<div class="side-plan"><div class="sp-t">${ic("shield", 18)}<div><b>${esc(p.name)}</b><span>${p.code === "community" ? `${Math.max(0, p.scanLimit - p.scansUsed)} scans left this month` : p.endsAt ? `Paid until ${new Date(p.endsAt).toLocaleDateString()}` : "Active"}</span></div></div><button class="sp-btn" id="sidePlans" type="button">${p.code === "community" ? "Upgrade" : "See plans"}</button></div>`;
  }

  return { view, leave, searchBox, wireSearch, planCard, nowLine };
};
