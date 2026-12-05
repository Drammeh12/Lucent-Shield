# Lucent Shield

Security you can actually see. Built by **Bash Lucent**.

Lucent Shield watches the code and websites you own, tells you in plain words what is exposed, and shows you the fix right next to the problem. It runs as a command line tool and as a live web dashboard with a big padlock that stays green when you are safe and turns red the moment something changes.

> Only test systems you own or have explicit permission to test. Scanning other people's systems without authorisation is illegal in most places. Lucent Shield is a defensive tool. It inspects and reports, it never attacks.

## What it does

**White box, your code.** Point it at a GitHub repository (or, from the command line, a local folder) and it looks for:

- Leaked secrets: API keys, tokens, private keys and passwords committed to code (AWS, Stripe, Paystack, GitHub, Google, Slack, JWTs, and generic assignments). Evidence is redacted, so the report is safe to share.
- Vulnerable dependencies: npm (`package.json`) and PyPI (`requirements.txt`) checked against the [OSV](https://osv.dev) database of known vulnerabilities, with the fixed version to move to.
- Insecure code patterns: command injection, `eval`, XSS sinks, wildcard CORS, unpinned `jwt.verify`, disabled TLS checks, weak randomness, `subprocess(shell=True)`, `yaml.load`, `pickle`, debug mode, weak password hashing, and more.
- Data flow: in PHP, Python and JavaScript it follows request input through your variables, even across several lines, to where it is used. If it reaches a database query, a shell command, a file path, an outbound request or a redirect without being cleaned or checked first, that is reported along with the line where the input came in. Input that passes through a sanitiser (like `intval` or `int()`) or a validation check (like `is_numeric` or an allow list) is recognised as safe.

**Black box, your website.** Give it a site you own and it checks the outside view the way a visitor's browser sees it: security headers, TLS, cookie flags, information disclosure, and files that should never be public. Every request is read only. It never fuzzes, brute forces or changes anything.

**Forensics.** Inspect a file or an artifact, capture its fingerprint, and surface anything that looks out of place.

**Overview.** The first page after signing in shows where you stand: monitored assets, the share without serious problems, open critical findings, active incidents, time to fix, repairs, a globe of what is connected, a live feed and compliance evidence. Every figure comes from your own records. Search everything with Ctrl K.

**Scan page.** A big padlock on a shield: red and open when an asset is exposed, amber when it is monitored but serious fixes are waiting, green and closed when it is monitored and nothing serious was found. Add a site and watch the scan run live, with the real findings streaming in, then press Monitor.

**Continuous monitoring.** After you press Monitor, it re-checks on a schedule and alerts you when things get worse or recover. Alerts show in the dashboard, and can also go to Slack or Discord. Monitoring finds problems; it does not change your site or block attackers.

**Compliance evidence.** The Compliance page maps 34 controls from ISO/IEC 27001:2022, SOC 2, NIST CSF 2.0 and Nigeria's Data Protection Act 2023 to what Lucent Shield's own records show (two-step login, roles, assessments, how fast serious findings are fixed, incidents, repairs, the Trust Ledger), with statements from your owners or admins where the platform cannot see something. It shows gaps plainly and exports an evidence pack for your auditor. It is not an audit or a certification, and it never says "compliant".

**Cloud accounts, servers and clusters.** Connect AWS, Microsoft Azure or Google Cloud with read-only access, without giving Lucent Shield any secret (an AWS role, or Azure and Google trusting Lucent Shield's own short-lived tokens), or with a read-only key if you prefer, and Lucent Shield reviews their security settings: who has full control, people without MFA, old keys, ports and databases open to the internet, public storage, audit logging. Add a server or a Kubernetes cluster, run the small agent, and every container or workload is checked for risky settings. Both feed the same findings, incidents and compliance pages.

**App SDKs.** Small libraries for Node.js, Python, Go and Java let your own application tell Detective about failed sign-ins, refused requests and errors, so it can spot password guessing, account takeovers, probing and error spikes after a deployment. User names are hashed before they leave your server.

**Departments.** Divide an organisation into departments with their own leads. Leads add people, invite new ones and move assets in their departments without being admins, and anyone limited to their departments sees only those assets.

**Shielded on Bash Cloud.** Sites hosted on Bash Cloud sit behind Lucent Shield: every visit passes through it, which blocks common attacks in the address (SQL, script and command injection, path traversal), never serves secret files, limits password guessing and adds missing security headers. Lucent Shield recognises these sites when it scans them and shows them as **Shielded**.

## Reports

Every scan produces a **Security Assessment Report** in the structure clients and auditors expect:

1. Executive summary with an overall risk rating
2. Scope and authorization, including the recorded permission for the scan and proof of domain ownership
3. Methodology and rules of engagement
4. Findings summary, each with an ID, severity, risk score, CWE number and OWASP Top 10 category
5. Detailed findings with location, evidence, description and recommendation
6. Remediation plan with a fix-by deadline for each severity
7. Limitations
8. Reviewer notes and sign-off, for a security professional to add anything confirmed by hand

In the dashboard, open an asset's report and choose **Full assessment report (PDF)**, then **Save as PDF**. HTML, Markdown and JSON downloads are there too. Lucent Shield never exploits what it finds, so the report is an assessment, not a penetration test.

## Guided video

A narrated, animated walkthrough explains every part of the app: creating an account, the dashboard, choosing a scan, giving permission, proving you own a website, the live scan, the fixes and the report, Monitor and what the padlock colours mean, shielding on Bash Cloud, alerts and activity, the Assets page, and two-step login. Open it with **Watch how Lucent Shield works** on the log in and sign-up pages, or **How it works** at the top of the dashboard. It also opens once by itself after a new account is created. Captions are always shown; the voice can be switched off. On a phone, the demo phone sits above the presenter.

## For companies

The company guide at `/companies` is the playbook for making Lucent Shield part of how a company works: who owns it, the role to give each person, departments, how to connect websites, code, clouds, servers and your own apps, and the daily, weekly, monthly and quarterly routine. A second video, **Lucent Shield for companies**, acts it out for an example bank. Both are linked from the Organisation page, Settings and the sign-in page.

## Only test what you own

Lucent Shield is strict about who may test what.

- Every scan asks for explicit authorisation at the moment you run it, and records it with a timestamp.
- A website cannot be scanned until you prove you control the domain: publish a token we give you as a file on the site or as a DNS record, or, if you are not technical, ask the Lucent Shield team, and a person confirms it with you before the admin approves it. An authenticator code is not accepted as proof, because it proves who you are, not that you own the website.
- Forensic examination asks you to attest to lawful authority (ownership, written permission, or a warrant or court order) and to record a reference for it.

## Run the command line tool

```bash
git clone https://github.com/Drammeh12/Lucent-Shield
cd Lucent-Shield
npm install
```

Needs Node.js 22.13 or newer. The only dependency is `tsx`, so there is nothing to build.

```bash
# scan a repository you own and read the report in your terminal
npm run scan -- /path/to/your/project

# write the assessment report as a print-ready HTML page (save it as PDF from a browser)
npm run scan -- /path/to/your/project --format html --out report.html

# only show high and critical issues, and fail CI if any are found
npm run scan -- /path/to/your/project --min high
```

Report formats are `md` (the default), `html` and `json`. The scanner never changes your files, and it never sends your code anywhere. Only dependency names and versions go to the OSV database to check for known vulnerabilities. It exits with code `1` when a critical or high issue is found, so it drops straight into a CI pipeline.

## Run the web dashboard

```bash
npm run web
# then open http://localhost:4600
```

Open it and create an account. Each account sees only its own assets, scans and alerts.

To become the admin, set an admin email and password before you start, then create your account with exactly that email and that password:

```bash
LUCENT_ADMIN_EMAIL="you@yourcompany.com" LUCENT_ADMIN_PASSWORD="a-long-admin-password" npm run web
```

Nobody else can create an account with the admin email, because it needs the admin password. The admin account also gets the Admin tab.

Every account sets up **two-step login** straight after signing up: install Google Authenticator (Play Store or App Store), scan the QR code, and type the 6-digit code. Nothing else works until it is done, and from then on logging in needs the password and a code from the phone. Ten one-time recovery codes cover a lost phone, and Settings has **Move to a new phone**. (Set `LUCENT_REQUIRE_2FA=0` only for local development.)

## Deploy

A Dockerfile is ready for Bash Cloud or any Docker host.

```bash
docker build -t lucent-shield .
docker run -p 4600:4600 -e LUCENT_ADMIN_EMAIL="you@yourcompany.com" -e LUCENT_ADMIN_PASSWORD="a-long-admin-password" -v lucent-data:/data lucent-shield
```

Settings you pass through the environment:

- `LUCENT_ADMIN_EMAIL`: the email of the admin account. Create your account with this email to get the Admin tab: every account, the authorization audit trail (with a download), sign-in and sign-up attempts, all assets, and the server's health and safety settings.
- `LUCENT_ADMIN_PASSWORD`: needed once, to create the admin account. Without it, nobody can sign up with the admin email.
- `LUCENT_SIGNUPS=closed`: stop new accounts. The admin, and people invited into an organisation, can still create theirs.
- `TRUST_PROXY=1`: mark the login cookie Secure when you serve over HTTPS behind a proxy.
- `LUCENT_GITHUB_TOKEN`: a token so the admin's white box scans can reach private GitHub repositories. Other accounts never use it.
- `LUCENT_ALERT_WEBHOOK`: a Slack or Discord webhook to also receive monitoring alerts.
- `LUCENT_LIVE_SEC` (default 10): how often live monitoring visits each monitored site (is it up, erroring, did a security header disappear). Minimum 5.
- `LUCENT_LIVE_FILES_SEC` (default 60): how often live monitoring checks for newly exposed secret files and the certificate. Minimum 30.
- `LUCENT_SCAN_INTERVAL_MIN` (default 60): how often a full scan runs on each monitored asset.
- `LUCENT_DATA_DIR`: where to keep the database (`lucent.db`) and the ledger key (defaults to `/data` in Docker). Put it on a persistent disk.
- `LUCENT_LEDGER_KEY`: a long random secret that signs the Trust Ledger's checkpoints. If unset, a key file is created in the data directory; setting it as a secret variable is stronger.
- `LUCENT_BASHCLOUD_URL`: Bash Cloud's address (for example `https://bashcloud.example`). Turns on single sign-on from Bash Cloud, signed deployment events and Bash Cloud prices.
- `LUCENT_BASHCLOUD_PUBLIC_KEY`: optional. Pins Bash Cloud's signing key (copy `key` from `<Bash Cloud>/.well-known/bashcloud-signing-key`) instead of fetching it.
- `LUCENT_CONTACT_EMAIL`: where customers are told to write about Enterprise, Sovereign and MSSP, or to pay by other means (default `saleem@bashcloud.io`).
- `LUCENT_PAYSTACK_SECRET_KEY`: turns on online payment through Paystack (card, bank transfer, USSD). Set the webhook address in your Paystack dashboard to `<your address>/api/v1/billing/paystack`. Owners pay from Plans; the plan switches on only when Paystack confirms the exact amount. `LUCENT_PAYSTACK_USD=1` also offers dollars, if your Paystack account takes them. Without a key, the platform admin switches plans on by hand.
- `LUCENT_PRICES`, `LUCENT_BASHCLOUD_DISCOUNT`: change prices (for example `{"starter":{"ngn":6000,"usd":5}}`) and the Bash Cloud discount in percent (default 25).
- `LUCENT_LIMITS=off`: no plan limits (a private installation).
- `LUCENT_SOVEREIGN=1`: no outside calls of Lucent Shield's own (no site icons from Google, no public advisory database). See `docs/SOVEREIGN.md` for installing on your own servers.
- `LUCENT_OSV_URL`: an internal mirror of the OSV advisory database, used instead of api.osv.dev.
- `LUCENT_SECRETS_KEY`: a long random secret that encrypts cloud access keys. If unset, a key file is created in the data directory; setting it as a secret variable, apart from the database, is stronger.
- `LUCENT_AWS_ACCESS_KEY_ID`, `LUCENT_AWS_SECRET_ACCESS_KEY`: this installation's own AWS identity, used only to step into the read-only roles customers create (`sts:AssumeRole`). Give it no other permission. Without it, customers connect AWS with a read-only key instead. `LUCENT_AWS_ACCOUNT_ID` is optional (otherwise it is looked up).
- `LUCENT_HOST`: the network address to listen on. Leave it empty to listen everywhere; set `127.0.0.1` when a proxy on the same server (Caddy or nginx) handles HTTPS, so Lucent Shield cannot be reached around it.
- `LUCENT_PUBLIC_URL`: Lucent Shield's public address. When it is HTTPS, Lucent Shield also acts as an OpenID Connect issuer (`/.well-known/openid-configuration`), so Azure and Google Cloud can trust it without a stored secret. `LUCENT_OIDC_KEY` (a PEM private key) is optional; otherwise one is created in the data directory, and the platform admin can replace it from the Admin page (the new key is published an hour before it starts signing). With `LUCENT_OIDC_KEY` set, replace it there and put the old one in `LUCENT_OIDC_PREVIOUS_KEY` for an hour.
  It is also used in the agent and SDK install commands.
- `LUCENT_ALLOW_INTERNAL=1`: allow assessing sites and repositories on private networks (for an installation inside your own network). Cloud metadata addresses stay blocked.

### Upgrading from 0.19 or earlier

The first start of 0.20 moves the old data files into the database: every account gets a personal workspace holding its assets, alerts and history, paid plans carry over, and everyone gets a 14-day trial once. The old files are kept in `json-backup-<date>/` in the data directory. To go back, stop 0.20, move those files back into the data directory, delete `lucent.db`, and start the older version.

### Linking with Bash Cloud

1. On Bash Cloud, set `BASHCLOUD_LUCENT_SHIELD_URL` to Lucent Shield's address.
2. On Lucent Shield, set `LUCENT_BASHCLOUD_URL` to Bash Cloud's address (and, ideally, `LUCENT_BASHCLOUD_PUBLIC_KEY`).
3. Redeploy both. Lucent Shield's Integrations page shows **Connected** when it works.

More detail: `docs/ARCHITECTURE-ASSESSMENT.md`, `docs/API.md`, `docs/THREAT-MODEL.md`, `docs/IMPLEMENTATION-REPORT.md`, `docs/SOVEREIGN.md`.

## How well it works

Lucent Shield is checked two ways, and you can run both yourself with `npm test` and `npm run bench`.

- A built-in benchmark plants 104 known issues in a sample project, next to safe code that looks almost the same. It catches all 104 and raises no false alarms on the safe code.
- It is also run against well-known, deliberately vulnerable open-source apps: OWASP NodeGoat, DVWA and PyGoat. It finds their documented SQL injection, command injection, file inclusion, SSRF and path traversal flaws, and leaves their secure reference code alone. On real production codebases the data-flow checks add no false alarms.

## Honest limits

An automated scan catches a lot of common problems quickly, but it is not a replacement for a human penetration test. A clean scan is good news, not a promise. Treat findings as leads to confirm, and fix the ones that matter.

## About

Lucent Shield is a product of Bash Lucent, built alongside Bash Cloud, ClearKobo and Naija Campus. It is not affiliated with any other product that shares a name.
