/*
 * Lucent Shield's guided video: the presenter explains, the phone shows each
 * step being done. Opened with LucentTour.open() from the log in and sign-up
 * pages, the top bar, and once automatically after a new account is created.
 * LucentTour.open({ company: true }) plays the company version instead.
 */
(function () {
  "use strict";

  function scenes() {
    const el = window.Guide.el;
    const bar = (title, right) => el("div", { class: "ls-bar" }, el("img", { src: "/guide-mark.png", alt: "" }), el("span", { text: title || "Lucent Shield" }), right ? el("span", { class: "r", text: right }) : null);
    const body = (...kids) => el("div", { class: "ls-body" }, ...kids);
    const btn = (text, cls = "") => el("div", { class: `ls-btn ${cls}`, text });
    const field = (label) => { const v = el("div", { class: "ls-input" }); return { box: el("label", { class: "ls-field" }, el("span", { text: label }), v), v }; };
    const hidden = (n) => { n.classList.add("g-hide"); return n; };
    const row = (dot, title, meta, tag, tagCls) => el("div", { class: "ls-row" }, el("span", { class: `ls-dot ${dot}` }), el("div", {}, el("div", { text: title }), meta ? el("div", { class: "m", text: meta }) : null), tag ? el("span", { class: `ls-tag e ${tagCls || ""}`, text: tag }) : null);
    const log = () => el("div", { class: "ls-log" });
    const line = (cls, text) => el("div", {}, el("span", { class: cls, text: { ok: "✓ ", bad: "✕ ", warn: "! ", run: "› " }[cls] || "· " }), text);
    const check = (text) => el("div", { class: "ls-check" }, el("i"), el("span", { text }));
    const steps = (n) => el("div", { class: "ls-steps" }, el("span", { class: n > 1 ? "done" : "on", text: "1 Scan" }), el("span", { class: n === 2 ? "on" : n > 2 ? "done" : "", text: "2 Monitor" }));
    function lock(state) {
      const w = el("div", { class: `ls-lock ${state}` });
      w.innerHTML = `<div class="orb"><i>&lt;&gt;</i><i>API</i><i>DB</i><i>SRV</i></div>
        <svg viewBox="0 0 160 180" aria-hidden="true">
          <path class="sh" d="M80 6 L146 30 V84 C146 128 118 160 80 174 C42 160 14 128 14 84 V30 Z"/>
          <g transform="translate(35 40) scale(.75)">
            <path class="sk" d="M38 58 V42 a22 22 0 0 1 44 0 V58"/>
            <rect class="bd" x="26" y="58" width="68" height="62" rx="14"/>
            <circle class="kh" cx="60" cy="86" r="7"/><rect class="kh" x="57" y="88" width="6" height="16" rx="3"/>
          </g></svg>`;
      return w;
    }

    return [
      {
        title: "Welcome",
        pose: "wave",
        say: "Hi, welcome to Lucent Shield by Bash Lucent! It finds the security holes in code and websites you own, shows you exactly how to fix each one, then keeps watching so you know the moment something changes. Let me show you every part of it.",
        async build(screen, api) {
          const hero = el("div", { class: "ls-hero" },
            el("img", { src: "/guide-mark.png", alt: "" }),
            el("h3", { text: "Lucent Shield" }),
            el("p", { text: "Scan · Detect · Secure" }),
            hidden(el("div", { class: "ls-toast", text: "Security you can actually see" })));
          screen.append(hero);
          await api.wait(1500);
          await api.reveal(hero.lastChild);
        },
      },
      {
        title: "Create your account",
        pose: "point",
        say: "First, create your account. Type your name, your email and a password of at least ten characters. Tick the box to agree to the Terms, which also means you promise to scan only what you own or are allowed to test. Then press Create account. Passwords found in data breaches are refused, so pick one of your own. Coming from Bash Cloud? You will see Continue with Bash Cloud instead: Bash Cloud signs you in, with no new password, and your apps are already connected.",
        async build(screen, api) {
          const name = field("Name"), email = field("Email"), pass = field("Password");
          const agree = check("I agree to the Terms and will only scan what I own or am authorised to test.");
          const go = btn("Create account");
          screen.append(bar(), body(el("div", { class: "ls-h", text: "Create your account" }), btn("Continue with Bash Cloud", "ghost"), name.box, email.box, pass.box, agree, go));
          await api.wait(700);
          await api.type(name.v, "Amaka Obi", 60);
          await api.type(email.v, "amaka@myshop.ng", 45);
          await api.type(pass.v, "••••••••••••", 40);
          await api.tap(agree); agree.classList.add("on");
          await api.tap(go);
        },
      },
      {
        title: "Secure it with your phone",
        pose: "point",
        say: "Straight after creating your account, you secure it with your phone. Install Google Authenticator from the Play Store on Android, or the App Store on iPhone. Open it, tap plus, and scan the QR code on your screen. Type the six-digit code it shows, and save your recovery codes. From then on, logging in needs your password and that code.",

        async build(screen, api) {
          const on = btn("Activate");
          screen.append(bar("Settings"), body(el("div", { class: "ls-h", text: "Turn on your authenticator" }), el("p", { class: "ls-p", text: "1. Install Google Authenticator  2. Tap +  3. Scan the code  4. Type the 6 digits" }), on));
          await api.wait(1100);
          await api.tap(on);
          const code = el("div", { class: "ls-code" }, ..."482913".split("").map(() => el("span")));
          screen.querySelector(".ls-body").append(hidden(el("div", { class: "ls-qr" }, el("div"))), hidden(code));
          await api.reveal(screen.querySelector(".ls-qr"));
          await api.reveal(code);
          for (const [i, d] of [..."482913"].entries()) { code.children[i].textContent = d; await api.wait(140); }
          screen.querySelector(".ls-body").append(hidden(el("div", { class: "ls-toast", text: "✓ Account secured" })));
          await api.reveal(screen.querySelector(".ls-toast"));
        },
      },
      {
        title: "Your dashboard",
        pose: "point",
        say: "This is your dashboard. At the top: how many assets you have, how many are monitored, how many are exposed with serious problems, and how many scans you have run. An asset is simply something you protect: your code, or your website.",
        async build(screen, api) {
          const stats = el("div", { class: "ls-stats" }, ...[["0", "Assets"], ["0", "Monitored"], ["0", "Exposed"], ["0", "Scans run"]].map(([n, l]) => el("div", { class: "ls-stat" }, el("b", { text: n }), el("span", { text: l }))));
          screen.append(bar("Dashboard", "Amaka"), body(stats, el("div", { class: "ls-h", text: "Scan, then monitor" }), steps(1), lock(""), el("div", { class: "ls-word", text: "Waiting for your first scan" })));
          await api.wait(1200);
          for (const s of stats.children) { await api.tap(s); }
          api.hideTap();
        },
      },
      {
        title: "Step 1: choose a scan",
        pose: "think",
        say: "Step one is the scan. Choose White box to check your code: paste your GitHub repository address, and Lucent Shield looks for leaked passwords and keys, risky code and outdated packages. Choose Black box to check your live website from the outside, the way a visitor or an attacker sees it.",
        async build(screen, api) {
          const white = el("div", { class: "ls-type" }, el("b", { text: "White box" }), "Your code");
          const black = el("div", { class: "ls-type on" }, el("b", { text: "Black box" }), "Your website");
          const input = el("div", { class: "ls-input" });
          screen.append(bar("Dashboard"), body(steps(1), el("div", { class: "ls-types" }, white, black), input, btn("Scan code")));
          await api.wait(800);
          await api.tap(white); white.classList.add("on"); black.classList.remove("on");
          await api.type(input, "https://github.com/amaka/myshop", 40);
          await api.wait(600);
          await api.tap(black); black.classList.add("on"); white.classList.remove("on");
          input.textContent = "";
          screen.querySelector(".ls-btn").textContent = "Scan website";
          await api.type(input, "https://myshop.ng", 55);
        },
      },
      {
        title: "Your permission, every time",
        pose: "point",
        say: "Before any scan, Lucent Shield asks for your permission. You confirm that you own it, or are allowed to test it. This is recorded with the date and time, every single time, so there is always proof that the test was allowed.",
        async build(screen, api) {
          const c = check("I own this website or have explicit authorisation to test it, and I give Lucent Shield permission to scan it.");
          const go = btn("Authorise & scan");
          screen.append(bar("Dashboard"), body(el("div", { class: "ls-modal" }, el("b", { text: "Authorization required" }), el("div", { class: "ls-mono", text: "https://myshop.ng" }), c, go, el("span", { text: "Recorded with a timestamp." }))));
          await api.wait(1400);
          await api.tap(c); c.classList.add("on");
          await api.tap(go);
        },
      },
      {
        title: "Prove you own the website",
        pose: "think",
        say: "For a website, you prove you own it once, so nobody can use Lucent Shield to scan someone else's site. Pick one way. Upload a small file we give you to your website, or add a short text record in your domain's DNS settings. Not technical? Choose Ask our team, and a person will check it with you. You can also email the steps to your developer. And if your site is hosted on Bash Cloud, you skip this step completely: Bash Cloud already knows the site is yours.",
        async build(screen, api) {
          const file = el("div", { class: "on" }, el("b", { text: "Upload a file" }), "Change your site's files");
          const dns = el("div", {}, el("b", { text: "Add a DNS record" }), "Change domain settings");
          const ask = el("div", {}, el("b", { text: "Ask our team" }), "A person checks it");
          const how = el("div", { class: "ls-mono", text: "myshop.ng/.well-known/lucent-verify.txt" });
          const verify = btn("Verify ownership");
          screen.append(bar("Verify myshop.ng"), body(el("div", { class: "ls-seg three" }, file, dns, ask), btn("Download lucent-verify.txt", "ghost"), how, verify));
          await api.wait(1200);
          await api.tap(dns); dns.classList.add("on"); file.classList.remove("on");
          how.textContent = "TXT  @  lucent-verify=7f3a…";
          await api.wait(900);
          await api.tap(file); file.classList.add("on"); dns.classList.remove("on");
          how.textContent = "myshop.ng/.well-known/lucent-verify.txt";
          await api.tap(verify);
          screen.querySelector(".ls-body").append(hidden(el("div", { class: "ls-toast", text: "✓ Verified. You own this site." })));
          await api.reveal(screen.querySelector(".ls-toast"));
        },
      },
      {
        title: "Watch the scan live",
        pose: "point",
        say: "Now the scan runs, and you watch it live. Each check appears as it happens, then every problem it finds, coloured by how serious it is: red for critical and high, amber for medium. The padlock stays open and red while your site is exposed.",
        async build(screen, api) {
          const l = log();
          const lk = lock("red");
          const word = el("div", { class: "ls-word", text: "SCANNING" });
          screen.append(bar("Dashboard"), body(steps(1), lk, word, l));
          const lines = [["run", "Resolving myshop.ng"], ["", "Checking HTTPS and the certificate"], ["", "Reading the security headers"], ["", "Looking for files that should never be public"], ["run", "3 issues found:"], ["bad", "HIGH  .env file is public"], ["warn", "MEDIUM  Missing Content-Security-Policy"], ["", "LOW  Missing clickjacking protection"]];
          for (const [c, t] of lines) { l.append(hidden(line(c, t))); await api.reveal(l.lastChild, 520); }
          word.textContent = "EXPOSED";
        },
      },
      {
        title: "See exactly how to fix it",
        pose: "point",
        say: "Tap See the fixes. Every problem shows where it is, what it means, and the exact steps to fix it. You can also download a full Security Assessment Report as a PDF, with an executive summary, risk scores, and a fix-by date for each issue. Share it with your developer or your client.",
        async build(screen, api) {
          const fix = el("div", { class: "ls-row" }, el("span", { class: "ls-tag r", text: "HIGH" }), el("div", {}, el("div", { text: ".env file is public" }), el("div", { class: "m", text: "Fix: block /.env on your server, then rotate the keys in it" })));
          const pdf = btn("Full assessment report (PDF)");
          screen.append(bar("Report"), body(fix, el("div", { class: "ls-row" }, el("span", { class: "ls-tag a", text: "MED" }), el("div", {}, el("div", { text: "Missing Content-Security-Policy" }), el("div", { class: "m", text: "Fix: add a CSP header" }))), pdf));
          await api.wait(1300);
          await api.tap(pdf);
          const doc = hidden(el("div", { class: "ls-doc" }, el("div", { class: "cv", text: "Security Assessment Report" }), el("b", { text: "Overall risk: High" }), el("div", { class: "ln" }), el("div", { class: "ln s" }), el("div", { class: "ln" })));
          screen.querySelector(".ls-body").append(doc);
          await api.reveal(doc);
        },
      },
      {
        title: "Step 2: Monitor",
        pose: "cheer",
        say: "Step two: press Monitor. You give permission once for Lucent Shield to watch your site live, checking it every few seconds, and alert you the moment anything goes wrong. The padlock closes and your code, API, database and server start circling it. Monitoring finds problems; you make the site safe by applying the fixes.",
        async build(screen, api) {
          const lk = lock("red");
          const word = el("div", { class: "ls-word", text: "EXPOSED" });
          const prot = btn("Monitor");
          screen.append(bar("Dashboard"), body(steps(2), lk, word, prot));
          await api.wait(1200);
          await api.tap(prot);
          lk.className = "ls-lock amber closed";
          word.textContent = "MONITORED";
          await api.wait(1400);
          lk.className = "ls-lock green closed";
          word.textContent = "MONITORED";
          screen.querySelector(".ls-body").append(hidden(el("div", { class: "ls-toast", text: "Monitoring is on" })));
          await api.reveal(screen.querySelector(".ls-toast"));
        },
      },
      {
        title: "Green, amber and red",
        pose: "think",
        say: "What the colours mean. Red and open: serious problems found, not monitored. Amber and closed: monitored, but critical or high fixes are still waiting. Green and closed: monitored, and nothing serious was found at the last scan. Fix the issues and scan again to turn it green.",
        async build(screen, api) {
          const items = [["red", "Red and open: exposed, not monitored"], ["amber closed", "Amber and closed: monitored, fixes still to make"], ["green closed", "Green and closed: monitored, nothing serious found"]]
            .map(([c, t]) => hidden(el("div", { class: "ls-row ls-mini" }, lock(c), el("span", { text: t }))));
          screen.append(bar("Dashboard"), body(...items));
          for (const r of items) await api.reveal(r, 900);
        },
      },
      {
        title: "Shielded on Bash Cloud",
        pose: "cheer",
        say: "Host your site on Bash Cloud and it is shielded from its first visit. Open Lucent Shield from Bash Cloud and you are signed in with your app already connected: nothing to set up. Every visit passes through Lucent Shield first. An attack like SQL injection is blocked with a warning. A second attack gets a final warning. The third locks that browser, that session and that account out, and refreshing does not help. Attack tools are locked out on their first request, and hidden traps catch bots at once.",
        async build(screen, api) {
          const url = el("div", { class: "ls-row ls-url" }, el("span", { class: "sl", text: "🛡" }), el("b", { text: "myshop.apps.bashcloud.io" }), el("span", { class: "sl", text: "🛡" }));
          const rows = [["a", "SQL injection", "GET /item?id=1 UNION…", "Warning 1 of 2"], ["a", "Script in a form", "POST /contact", "Final warning"], ["r", "Third attack", "Browser, session and account", "Locked out"], ["r", "sqlmap, an attack tool", "First request", "Locked out"], ["r", "Bot filled a hidden trap", "POST /signup", "Locked out"]].map(([d, t, m, tag]) => hidden(row(d, t, m, tag, d === "r" ? "r" : "a")));
          const lk = lock("green closed");
          lk.style.zoom = "0.45"; // smaller here, so every blocked attempt fits on the screen
          screen.append(bar("Lucent Shield · Shielded"), body(url, lk, ...rows));
          await api.wait(900);
          for (const r of rows) await api.reveal(r, 650);
        },
      },
      {
        title: "More than attacks",
        pose: "think",
        say: "The shield also checks uploaded files, so a web shell hidden in a photo never reaches your server. It stops stolen password lists, where one visitor tries many different accounts. And it hides leaks on the way out: if your app crashes and shows its error, or a secret key slips into a page, your visitors never see it. Anyone locked out of one site is watched on every other site for a week, so each new customer makes everyone safer.",
        async build(screen, api) {
          const rows = [["r", "Web shell inside photo.jpg", "Upload refused", "Locked out"], ["r", "One visitor, 6 accounts in 10 min", "A stolen password list", "Stopped"], ["g", "Crash page with a stack trace", "Replaced before visitors saw it", "Leak hidden"], ["g", "AWS key in a page", "Hidden by Lucent Shield", "Leak hidden"], ["c", "Locked out elsewhere this week", "No first warning here", "Watched"]].map(([d, t, m, tag]) => hidden(row(d, t, m, tag, d === "r" ? "r" : d === "g" ? "g" : "")));
          screen.append(bar("Lucent Shield · Shield activity"), body(...rows));
          for (const r of rows) await api.reveal(r, 650);
        },
      },
      {
        title: "Hosted somewhere else?",
        pose: "point",
        say: "Hosted on Vercel, Railway or your own server? Open your app in Assets and tap Protect your app. Make a key and copy a few lines into your code. Lucent Shield Guard then blocks the same attacks, with the same two warnings and lock-out, across every copy of your app. And one more line lets it switch the attacker's account off in your own app.",
        async build(screen, api) {
          const code = el("div", { class: "ls-mono", text: "export function middleware(request) {\n  return guard.handle(request, () => NextResponse.next());\n}" });
          code.style.whiteSpace = "pre-wrap";
          const ok = hidden(el("div", { class: "ls-toast", text: "✓ Guard on: attacks blocked in your app" }));
          screen.append(bar("Protect your app"), body(el("div", { class: "ls-h", text: "Block attacks: Next.js" }), code, btn("Copy"), ok));
          await api.wait(1400);
          await api.reveal(ok);
        },
      },
      {
        title: "Alerts and recent activity",
        pose: "point",
        say: "While monitored, Lucent Shield watches live: a quick check every few seconds, secret files every minute, and a full scan every hour. The moment something goes wrong, like a file becoming public, a setting being removed, or the site going down, that part of the map turns red and you get an alert on the bell. Tap the red part to see what happened, where, and how to fix it. Recent activity lists everything that really happened, in order.",
        async build(screen, api) {
          const rows = [row("r", "myshop.ng is now EXPOSED: 1 high", "just now"), row("g", "Monitoring turned on for myshop.ng", "2h ago"), row("c", "Ownership of myshop.ng proven", "2h ago"), row("", "Added myshop.ng", "2h ago")].map(hidden);
          screen.append(bar("Recent activity", "🔔 1"), body(...rows));
          for (const r of rows) await api.reveal(r, 550);
        },
      },
      {
        title: "Your assets",
        pose: "point",
        say: "The Assets page shows everything you look after, each with its own padlock. From here you can scan again, open the report, pause monitoring or remove an asset. Your assets are private: no other account can ever see them.",
        async build(screen, api) {
          const a = row("g", "myshop.ng", "Black box · scanned 1h ago", "Shielded", "g");
          const b = row("a", "myshop-api", "White box · scanned 3h ago", "Needs attention", "a");
          const again = btn("Scan again", "ghost");
          screen.append(bar("Assets"), body(a, b, again, btn("Report", "ghost")));
          await api.wait(1200);
          await api.tap(b);
          await api.tap(again);
        },
      },
      {
        title: "Why Lucent Shield",
        pose: "point",
        say: "So why Lucent Shield? It checks both your code and your live site. It explains every problem in plain words, with the fix right beside it. It keeps watching after the first scan. It blocks attacks live, on Bash Cloud or in your own app with the Guard, gives two warnings and then locks attackers out. And we test it against real attacks and publish the results, including the misses. It only ever tests what you own, and every action is recorded in a ledger nobody can quietly change. And it is priced in naira, for African businesses.",
        async build(screen, api) {
          const rows = [
            ["g", "Code and live site", "White box and black box"],
            ["g", "Plain words, real fixes", "The fix beside every problem"],
            ["g", "Watches live", "Checks every few seconds"],
            ["g", "Blocks attacks anywhere", "Built into Bash Cloud; Guard for other hosts"],
            ["g", "Two warnings, then locked out", "Browser, session and account"],
            ["g", "Measured, not promised", "1,246 test attacks; results published"],
            ["g", "Only what you own", "Permission and ownership, recorded"],
            ["g", "Priced for Africa", "Plans from ₦5,000 a month"],
          ].map(([d, t, m]) => hidden(row(d, t, m)));
          screen.append(bar("Why Lucent Shield"), body(...rows));
          for (const r of rows) await api.reveal(r, 600);
        },
      },
      {
        title: "You're ready",
        pose: "cheer",
        say: "That's everything: secure your account with your phone, choose a scan, give permission, prove ownership for websites, apply the fixes, then press Monitor. And for full shielding, host your site on Bash Cloud, or add the Guard to your app. You can watch this video again any time from the top of your dashboard. Stay safe out there!",
        async build(screen, api) {
          const hero = el("div", { class: "ls-hero" }, lock("green closed"), el("h3", { text: "You're ready" }), el("p", { text: "Scan · Detect · Secure" }));
          screen.append(hero);
          await api.wait(1200);
          api.hideTap();
        },
      },
    ];
  }

  /** The company video: setting Lucent Shield up so it becomes part of how a team works. */
  function companyScenes() {
    const el = window.Guide.el;
    const bar = (title, right) => el("div", { class: "ls-bar" }, el("img", { src: "/guide-mark.png", alt: "" }), el("span", { text: title || "Lucent Shield" }), right ? el("span", { class: "r", text: right }) : null);
    const body = (...kids) => el("div", { class: "ls-body" }, ...kids);
    const btn = (text, cls = "") => el("div", { class: `ls-btn ${cls}`, text });
    const hidden = (n) => { n.classList.add("g-hide"); return n; };
    const row = (dot, title, meta, tag, tagCls) => el("div", { class: "ls-row" }, el("span", { class: `ls-dot ${dot}` }), el("div", {}, el("div", { text: title }), meta ? el("div", { class: "m", text: meta }) : null), tag ? el("span", { class: `ls-tag ${tagCls || ""}`, text: tag }) : null);
    const input = () => el("div", { class: "ls-input" });
    const toast = (text) => hidden(el("div", { class: "ls-toast", text }));
    const showRows = async (screen, api, rows, ms = 600) => { for (const r of rows) await api.reveal(r, ms); };

    return [
      {
        title: "Lucent Shield for companies",
        pose: "wave",
        say: "Hello! This video is for companies. It shows how to set Lucent Shield up so it becomes part of how your team works every day: who does what, how everything you run gets connected, and the routine that keeps you safe. Let's set up a company together.",
        async build(screen, api) {
          const hero = el("div", { class: "ls-hero" }, el("img", { src: "/guide-mark.png", alt: "" }), el("h3", { text: "For companies" }), el("p", { text: "Set up · Connect · Run it every week" }), toast("Kola Bank, step by step"));
          screen.append(hero);
          await api.wait(1400);
          await api.reveal(hero.lastChild);
        },
      },
      {
        title: "1. One organisation for the company",
        pose: "point",
        say: "Step one. The owner, usually the head of IT or security, opens Organisation and creates one organisation for the company, for example Kola Bank. Everything the company protects lives there, apart from anyone's personal workspace. Only owners can pay for the plan or delete the organisation.",
        async build(screen, api) {
          const name = input();
          const go = btn("Create organisation");
          screen.append(bar("Organisation", "Owner"), body(el("div", { class: "ls-h", text: "New organisation" }), name, go));
          await api.wait(800);
          await api.type(name, "Kola Bank", 70);
          await api.tap(go);
          screen.querySelector(".ls-body").append(toast("✓ Kola Bank created. You are its owner."));
          await api.reveal(screen.querySelector(".ls-toast"));
        },
      },
      {
        title: "2. Invite the team with the right role",
        pose: "think",
        say: "Step two. Invite your people by email, each with the role that matches their job. Admins manage members and settings. Security staff add, scan and monitor. Auditors read everything, including the Trust Ledger, but change nothing. Viewers only read. The server checks the role on every action, so people can only do their part.",
        async build(screen, api) {
          const rows = [
            row("g", "tunde@kolabank.ng", "Manages members and settings", "Admin", "g"),
            row("c", "ifeoma@kolabank.ng", "Adds, scans, monitors, fixes", "Security", "a"),
            row("a", "audit@kolabank.ng", "Reads everything, changes nothing", "Auditor", ""),
            row("", "ceo@kolabank.ng", "Reads assets and reports", "Viewer", ""),
          ].map(hidden);
          screen.append(bar("Organisation", "Invite"), body(...rows));
          await api.wait(600);
          await showRows(screen, api, rows, 750);
        },
      },
      {
        title: "3. Departments",
        pose: "point",
        say: "Step three, for bigger companies. Create departments, like Engineering, Payments or Branches, and add people to them. A member placed in a department sees only that department's systems, so each team focuses on what it runs and nobody wanders into what is not theirs.",
        async build(screen, api) {
          const rows = [row("c", "Engineering", "6 people · 9 assets"), row("g", "Payments", "3 people · 4 assets"), row("a", "Branches", "2 people · 12 assets")].map(hidden);
          screen.append(bar("Departments"), body(...rows, hidden(btn("Add a department", "ghost"))));
          await showRows(screen, api, [...rows, screen.querySelector(".ls-btn")], 650);
        },
      },
      {
        title: "4. Add everything you run",
        pose: "think",
        say: "Step four: add everything the company runs. Code repositories. Websites, after proving you own each one. Cloud accounts on AWS, Azure and Google Cloud. Servers and clusters, through a small agent. And your own applications, through our SDKs. Put each in its department as you add it.",
        async build(screen, api) {
          const rows = [
            row("g", "kolabank.ng", "Website · ownership proven", "Web", "g"),
            row("g", "kola-mobile-api", "Code · GitHub", "Code", "g"),
            row("c", "AWS production", "Cloud · read-only role", "Cloud", "a"),
            row("c", "core-banking-01", "Server · Docker agent", "Server", "a"),
            row("a", "internet-banking app", "App · SDK key", "App", ""),
          ].map(hidden);
          screen.append(bar("Assets", "Add"), body(...rows));
          await showRows(screen, api, rows, 620);
        },
      },
      {
        title: "5. Clouds without passwords",
        pose: "point",
        say: "Connect clouds the safe way. On AWS, you create a read-only role that trusts Lucent Shield, with an external ID made just for your company. On Azure and Google Cloud, your cloud trusts Lucent Shield directly, so no secret is ever handed over. Lucent Shield can read your settings but never change them.",
        async build(screen, api) {
          const l = el("div", { class: "ls-log" });
          screen.append(bar("Integrations", "Cloud"), body(el("div", { class: "ls-h", text: "Connect AWS" }), el("div", { class: "ls-mono", text: "External ID: kolabank-7f3a…" }), l));
          const lines = ["› Role: SecurityAudit (read only)", "✓ Role assumed", "✓ 10 kinds of check", "✓ Nothing can be changed by Lucent Shield"];
          for (const t of lines) { l.append(hidden(el("div", { text: t }))); await api.reveal(l.lastChild, 560); }
        },
      },
      {
        title: "6. Servers and your own apps",
        pose: "point",
        say: "For servers, copy one command onto the server. It starts a small agent that only reads Docker or Kubernetes settings and reports them. For your own applications, make an app key and add a few lines with our SDK for Node.js, Python, Go or Java. Then Detective can see password guessing and attacks inside your app.",
        async build(screen, api) {
          const cmd = el("div", { class: "ls-mono", text: "" });
          screen.append(bar("Servers"), body(el("div", { class: "ls-h", text: "Run this on the server" }), cmd, hidden(row("g", "core-banking-01", "Reporting · 14 containers", "Online", "g")), hidden(el("div", { class: "ls-mono", text: "shield.loginFailed({ user, ip })" }))));
          await api.wait(600);
          await api.type(cmd, "docker run … lucent-agent", 40);
          const [, , r, sdk] = screen.querySelector(".ls-body").children;
          await api.reveal(r);
          await api.reveal(sdk);
        },
      },
      {
        title: "7. Monitor, and send alerts to the team",
        pose: "cheer",
        say: "Turn monitoring on for every asset. Lucent Shield watches each one live and alerts you the moment something goes wrong. Alerts land on the bell for everyone in the organisation. If your company runs Lucent Shield on its own servers, alerts can also go straight to a Slack or Discord channel, so the right people see them at once.",
        async build(screen, api) {
          const rows = [row("r", "kolabank.ng: new HIGH finding", "just now"), row("a", "AWS: a storage bucket became public", "1h ago"), row("g", "Monitoring on for 29 assets", "today")].map(hidden);
          screen.append(bar("Alerts", "🔔 2"), body(...rows));
          await showRows(screen, api, rows, 700);
        },
      },
      {
        title: "8. Daily: give every finding an owner",
        pose: "think",
        say: "Now the routine. Each morning the security lead opens Findings and gives every new problem to a person, who moves it to In progress. Nobody can simply say it is fixed: Lucent Shield marks a finding fixed only when the next scan proves it is gone. Accepting a risk needs a written reason and an owner or admin.",
        async build(screen, api) {
          const f = row("r", ".env file is public on kolabank.ng", "Open · no owner yet", "HIGH", "r");
          screen.append(bar("Findings", "12 open"), body(f, hidden(row("a", "Missing Content-Security-Policy", "In progress · Ifeoma", "MED", "a"))));
          await api.wait(700);
          await api.tap(f);
          f.querySelector(".m").textContent = "In progress · Ifeoma";
          await api.reveal(screen.querySelector(".ls-body").lastChild);
          await api.wait(700);
          f.querySelector(".m").textContent = "Fixed · confirmed by the next scan";
          f.querySelector(".ls-dot").className = "ls-dot g";
        },
      },
      {
        title: "9. When an attack starts: incidents",
        pose: "point",
        say: "When Detective sees an attack, like password guessing on your banking app or a server suddenly exposed, it opens an incident with a timeline of what happened. One person takes it, works it, and closes it with what was done. Fixes that change your systems need approval, and a high-risk fix needs a second person who did not propose it.",
        async build(screen, api) {
          const rows = [row("r", "Possible account takeover", "internet-banking app · 2 min ago", "High", "r"), row("a", "Someone is trying pages they may not open", "kolabank.ng · 1h ago", "Medium", "a")].map(hidden);
          const fix = hidden(row("c", "Proposed fix: block the address", "Needs approval by an admin", "Approve", "g"));
          screen.append(bar("Incidents"), body(...rows, fix));
          await showRows(screen, api, [...rows, fix], 700);
          await api.tap(fix);
        },
      },
      {
        title: "10. Audits and compliance",
        pose: "point",
        say: "For audits, the Compliance page gathers evidence from what Lucent Shield really sees, against ISO 27001, SOC 2, the NIST framework and the Nigeria Data Protection Act. Every scan, permission, change and approval is in the Trust Ledger, which cannot be edited. Give your auditor the Auditor role and let them export it. It is evidence for the auditor, not a certificate.",
        async build(screen, api) {
          const rows = [row("g", "ISO/IEC 27001", "Evidence from your scans and records"), row("g", "Nigeria Data Protection Act", "Evidence from your scans and records"), row("c", "Trust Ledger", "Checked: no entry changed", "Export", "g")].map(hidden);
          screen.append(bar("Compliance"), body(...rows));
          await showRows(screen, api, rows, 750);
        },
      },
      {
        title: "11. Your weekly rhythm",
        pose: "think",
        say: "Make it a habit. Every day, check new incidents and alerts. Every week, review open findings with the team and the owner of each one. Every month, download the assessment report for management and look at compliance. Every three months, review who has access and remove anyone who left.",
        async build(screen, api) {
          const rows = [row("r", "Every day", "Incidents and alerts"), row("a", "Every week", "Open findings, one owner each"), row("c", "Every month", "Report for management, compliance"), row("g", "Every 3 months", "Who has access, remove leavers")].map(hidden);
          screen.append(bar("The routine"), body(...rows));
          await showRows(screen, api, rows, 750);
        },
      },
      {
        title: "You're set up",
        pose: "cheer",
        say: "That's it. One organisation, the right roles, everything connected, monitoring on, and a routine the team follows. You can read all of this, step by step, on the company guide page, and watch this video again any time. Welcome aboard!",
        async build(screen, api) {
          const hero = el("div", { class: "ls-hero" }, el("img", { src: "/guide-mark.png", alt: "" }), el("h3", { text: "Your company is set up" }), el("p", { text: "Read the guide at /companies" }));
          screen.append(hero);
          await api.wait(1200);
          api.hideTap();
        },
      },
    ];
  }

  function open(opts) {
    if (!window.Guide) return null;
    return window.Guide.open({
      title: opts && opts.company ? "Lucent Shield for companies" : "How Lucent Shield works",
      scenes: opts && opts.company ? companyScenes() : scenes(),
      logo: "/guide-mark.png",
      logoBare: true,
      chestText: "Lucent Shield",
      chestSub: "Security Beyond Boundaries",
      hoodie: "#132a52",
      hoodieDark: "#0b1a36",
      lang: "en-GB",
      // F / M buttons: a female or male presenter, each with a matching voice.
      looks: {
        female: { hairStyle: "puffs", band: "#2fe6a6", skin: "#8a5233", skinDark: "#6f3f24" },
        male: { glasses: true, skin: "#7a4a2a", skinDark: "#5f3720" },
      },
      onClose: opts && opts.onClose,
    });
  }

  window.LucentTour = { open };
})();
