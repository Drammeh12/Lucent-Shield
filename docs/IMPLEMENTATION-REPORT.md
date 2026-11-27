# Implementation report: Lucent Shield 0.33 and Bash Cloud

Stage 1 of the Master Product Architecture directive: **foundation and the Bash Cloud link**, chosen by the founder from three options. Database: SQLite now, PostgreSQL-ready. Two-step login: stays compulsory for everyone.

## Stage 13 (0.33): teaching companies to run it

- **Company guide** (`/companies`, public): before you start, day one (organisation, two-step login, roles, departments), the first week (each kind of asset and exactly how to connect it), the routine (findings with one owner each, incidents, approvals, audits), a daily, weekly, monthly and quarterly rhythm, and a table of who does what. Every step describes what the product really does; where something depends on the installation (private repositories, Slack alerts) it says so.
- **Company video**: 13 scenes with the same presenter and phone, setting up an example bank. Opened from the guide, the Organisation page and Settings.
- **The guided videos now fit a phone**: the player had no small-screen layout, so the caption was squeezed into a narrow column and the demo phone was off screen. Now the demo phone sits on top and the presenter, smaller, beside the words.
- Contact addresses: `info@bashcloud.io` for questions, `saleem@bashcloud.io` for company plans and partnerships (the default for `LUCENT_CONTACT_EMAIL`).

## Stage 12 (0.32): paying online with Paystack

- **Owners pay from Plans.** They choose an edition, monthly or yearly, and 1 to 12 periods; the server works out the price with the same engine as before (Bash Cloud discount included, a year is 10 months) and sends them to Paystack's checkout page, where they pay by card, bank transfer or USSD. Lucent Shield never sees card details.
- **A plan switches on only when Paystack confirms it**: by its webhook, checked against the HMAC-SHA512 signature, or by Lucent Shield asking Paystack when the person returns. The reference, amount and currency must match what was asked for, and the payment is claimed and applied in one transaction, so a webhook sent several times, or a webhook and a return together, apply it once. More time on the same edition adds to what is left.
- A payment for a different amount or currency is kept as a "mismatch", recorded in the Trust Ledger, and switches nothing on. Started payments and plan payments are in the ledger too, and in the authorization audit.
- People who are not owners see "Only an owner can pay". Owners see their payment history in Plans. Without a Paystack key, Plans says online payment is not set up and the platform admin switches plans on as before.
- Files: `src/server/payments.ts`, `src/server/routes/billing.ts`, migration 11, `extendPlan` in `src/server/plans.ts` (now shared with the admin's plan switch).
- Tests: **109 of 109**. A stand-in Paystack follows the published request and response formats and checks what it is sent (amount as a string in kobo, allowed reference characters, stringified metadata). The test covers a page trying to set its own price, unsigned and wrongly signed webhooks, a lower amount, the right amount in the wrong currency, repeated webhooks, the return path alone, dollars, and a non-owner.
- Not yet run against Paystack's real test mode: do that with a `sk_test_` key before switching on live payments.

## Stage 11 (0.31): SDKs for Go and Java, and replacing the token key

- **Go SDK** (`sdk/go/lucentshield.go`, Go 1.18+, standard library only) with `net/http` middleware that counts 401, 403 and 5xx answers, and a **Java SDK** (`sdk/java/LucentShield.java`, Java 11+, no libraries) with a `response(status, ip, path)` call for a servlet filter or interceptor. Both send the same summary as the Node.js and Python SDKs, and the "Connect your app" drawer now has a language picker.
- **Replacing the token-signing key** (the key Azure and Google Cloud check Lucent Shield's tokens with). The platform admin does it from the Admin page. The new key is published at once and starts signing an hour later, because clouds may keep the key list for an hour; the old key stays published until the next replacement. If a key may have leaked, "at once" switches now and stops publishing the old key. Only the public half of an old key is kept. Each replacement is in the Trust Ledger. With `LUCENT_OIDC_KEY` set, the operator replaces it there and can publish the old one with `LUCENT_OIDC_PREVIOUS_KEY`.
- Tests: **108 of 108**. The Go and Java SDKs are compiled and run against the server, and must fingerprint a user name exactly as the Node.js SDK does; names, query strings and stack-trace lines are checked not to arrive. Key replacement is checked step by step: both keys published, the old one signing during the hour, tokens from before and after both checking, and a leaked key's tokens failing after "at once".
- Not yet run against real Azure or Google Cloud with a replaced key.

## Stage 10 (0.30): clouds without secrets, and app SDKs

- **Lucent Shield is now an OpenID Connect issuer** (when it has a public HTTPS address). It publishes its public key and signs ten-minute tokens whose subject names one organisation. Azure (a federated credential on the app registration) and Google Cloud (a workload identity pool with an OIDC provider, allowed to impersonate a read-only service account) trust that subject, so no client secret or key file is ever given to Lucent Shield. The Integrations page shows each customer their exact issuer and subject and the steps; key-based connection remains for installations without a public address.
- **SDKs for Node.js and Python**, one file each, no packages, served by Lucent Shield. They count failed and successful sign-ins, refused requests and errors (Express middleware for Node.js), and send a summary every 30 seconds. They never send request bodies, headers, cookies or query strings, only the first line of error messages, and they hash user names with the app key.
- **Detective's new rules for apps**: password guessing, credential stuffing (one address, many accounts), possible account takeover (a sign-in that works from a guessing address, high), probing (refused requests) and error spikes (linked to a recent deployment). Below the thresholds, summaries are kept without an incident.
- **App keys** from each website or repository card ("Connect your app"), shown once, stored as hashes.
- Files: `src/server/oidc.ts`, `src/server/routes/sdk.ts`, `sdk/node/lucent-shield.mjs`, `sdk/python/lucent_shield.py`, `appEvents` in `src/server/detective.ts`, federation in `src/scanners/azure.ts` and `gcp.ts`, migration 10.
- Tests: **105 of 105**. The stand-in Microsoft and Google fetch Lucent Shield's published key and check each token's signature, issuer, audience, subject and expiry, as they do, and refuse another organisation's subject. The real Node.js and Python SDKs run against the server; a user name, a query-string token, a card number in a path and a stack trace are checked not to reach it.
- As before, not yet run against real Azure, Google Cloud, or a production app.

## Stage 9b (0.29): Microsoft Azure, Google Cloud and Kubernetes

- **Azure**, with an app registration the customer gives only Reader (and Security Reader). Lucent Shield signs in with the client secret and reads Resource Manager with GET requests, following pages. It checks: network security groups open to the internet (all ports, or SSH, Remote Desktop, databases and other admin ports), storage accounts that allow public blobs, plain HTTP or old TLS, SQL servers open to every address or to all of Azure, key vaults without purge protection, more than three subscription Owners, no Defender plan, and an activity log that is not kept. If the registration can see several subscriptions, the customer chooses one.
- **Google Cloud**, with a service account the customer gives only Viewer and Security Reviewer. Lucent Shield signs its token request with the account's key (RS256) and asks only for the read-only scope. It checks: project roles granted to everyone, service accounts with Owner or Editor, personal email owners, Data Access logs off, firewall rules open to the internet, public buckets, buckets without public access prevention or with per-object ACLs, keys older than 90 days, and Cloud SQL open to every address or without SSL.
- **Kubernetes**, with the same agent program. Inside a cluster it uses its own service account; from a laptop it can work through `kubectl proxy`. The manifest (`/agent/kubernetes.yaml`) gives it a role that can only get and list pods, services, namespaces, network policies and cluster role bindings, never secrets or config maps, and runs it as a non-root pod with a read-only filesystem and no capabilities. Checks: privileged containers, the container runtime's socket mounted, system folders of the node mounted, host PID, IPC or network, powerful capabilities, containers that may run as root, unpinned images, databases exposed by LoadBalancer or NodePort services, cluster-admin given to everyone or to a service account, and namespaces without network policies. Replicas of one Deployment give one finding. Pods in kube-system are not checked, and the report says so.
- **Secrets are kept like AWS keys**: Azure client secrets and Google Cloud key files are encrypted with AES-256-GCM, bound to their asset, never shown again; replacing them only works for the same subscription or project.
- **Everywhere else**: the Overview shows Azure, Google Cloud and clusters on the globe; reports describe cloud and cluster checks in general terms; the sovereign list names all three providers.
- Files: `src/scanners/azure.ts`, `src/scanners/gcp.ts`, `src/server/kube.ts`, `agent/kubernetes.yaml`, the Kubernetes part of `agent/lucent-agent.mjs`, routes in `routes/cloud.ts` and `routes/agents.ts`.
- Tests: **103 of 103**. Stand-ins answer like Microsoft sign-in and Resource Manager, like Google's token endpoint (which verifies the RS256 signature with the key's public key, so a wrong key is refused) and Google's APIs, and like the Kubernetes API with paged pods. The real agent program reads the stand-in cluster, and a password in a pod's environment never reaches Lucent Shield. None of this has been run against a real Azure subscription, Google Cloud project or cluster yet.

## Stage 9a (0.28): AWS without a stored key

- **A read-only role instead of a key.** The customer creates a role, LucentShieldAudit, with only the SecurityAudit policy, trusting Lucent Shield's AWS account and requiring their organisation's external ID. Lucent Shield stores only the role's ARN; each assessment steps into it for one hour (`sts:AssumeRole`).
- **Two ways to create it**: a CloudFormation template downloaded from the Integrations page (Create stack, Upload a template file), or the IAM console steps, with Lucent Shield's account number and the external ID shown.
- **Accounts connected with a key can switch to a role**: once the role works, the stored key is deleted, and the person is told to deactivate it in AWS.
- **The confused deputy is closed**: the external ID is made by Lucent Shield, one per organisation, never chosen by a customer, so nobody can point Lucent Shield at another company's role. The role's account must match its ARN.
- Needs the installation's own AWS identity (`LUCENT_AWS_ACCESS_KEY_ID`, `LUCENT_AWS_SECRET_ACCESS_KEY`), which should have no permission except `sts:AssumeRole`. Without it, the page offers only the key method.
- Files: `src/server/awsrole.ts`, `assumeRole` in `src/scanners/aws.ts`, routes in `routes/cloud.ts`. Tests: **100 of 100** (the stand-in AWS checks the caller, the role name, the external ID and the session token like AWS does; another organisation's code is refused; the key is deleted after the move; nothing is stored for role-based accounts).
- As with the key method, this was tested against a stand-in, not a real AWS account.

## Stage 8 (0.27): the Overview

- **A new first page**, laid out after the founder's design: six figures (monitored assets, the share of assessed assets without serious problems, open critical findings, active incidents, average time to fix, repairs that worked), a globe of your infrastructure with a card per kind (Bash Cloud apps, AWS accounts, servers, websites, code) and health counts, security insights, recent activity, open findings by severity, a live feed of deployments, attacks, crashes and assessments, and compliance evidence per framework with the Trust Ledger.
- **Only real figures.** Every number comes from `GET /api/v1/overview`, which reads the organisation's records and respects department limits. A figure with nothing behind it yet shows a dash and says what would fill it. The design's "100% immutable", "Ready" compliance badges, Azure and Google Cloud cards, AI diagnostics and virtual lab were left out because they are not true or not built.
- **The globe** is drawn on a canvas from a coarse outline of the continents written for it. Its points are real: the AWS regions being checked, and the viewer's time zone. It stops turning for people who prefer less motion and pauses when the page is hidden.
- **Search** (Ctrl K) across assets, findings and incidents, limited to what the person may see, with arrow-key navigation.
- **Menu**: Overview first, then Scan (the scan-then-monitor page that used to be the dashboard); counts on Findings (open critical and high) and Incidents (active); the trial or plan, with days left, at the bottom of the side bar, and the version.
- **Side panels** now close with Escape and give focus back, and are announced as dialogs.
- Files: `src/server/routes/overview.ts`, `src/ui/overview.js`, `src/ui/globe.js`. Tests: **99 of 99** (`test/overview.test.ts`: no figure before there is data, real percentages, department limits, search access).

## Stage 7 (0.26): AWS accounts and servers with Docker

- **AWS, read-only.** An owner creates an IAM user with only the SecurityAudit policy and pastes its key. Lucent Shield asks AWS whose key it is, refuses root keys, and reviews: the root user's MFA and access keys, the password policy, console users without MFA, access keys older than 90 days, security groups open to the internet (all traffic, or SSH, Remote Desktop, databases and other admin ports) in every enabled region, default disk encryption, public buckets (by policy or access list), buckets without Block Public Access, and a multi-region CloudTrail trail. A check the key cannot make is reported as not checked.
- **Written without the AWS SDK**: request signing (Signature Version 4) checked against two cases of AWS's own published test suite, a small XML reader, and one client for the query, JSON and S3 APIs. Every request is signed for the region it goes to, and the tests confirm only read calls are made.
- **Keys kept safely**: AES-256-GCM, bound to the asset, in their own table, with the encryption key outside the database (`LUCENT_SECRETS_KEY` or `secrets.key`). Never sent back to the browser, written to the ledger or put in reports. Replacing a key only works with one for the same account.
- **The Docker agent**: one file, Node.js 18+, no packages, served by Lucent Shield at `/agent/lucent-agent.mjs`. It reads the Docker Engine API (over the socket or a read-only socket proxy) and reports host, Docker and container settings every five minutes. It never sends environment variables, files or logs, and refuses to send its token over plain HTTP except to localhost.
- **12 container checks run on the server**: privileged containers, the Docker socket inside a container, the server's processes or network shared, powerful capabilities, disabled seccomp or AppArmor, writable system folders, databases or the Docker API published on every interface, root users, images more than a year old, restart loops, and Docker running without seccomp. The agent's own socket access is explained as information, not flagged as an attack.
- **Tokens** are shown once, stored only as a SHA-256 hash, and can be replaced at once. A server whose agent goes quiet for three intervals raises one alert, and a ledger entry, until it reports again.
- **Everything else works on them**: findings tracking, Detective (new serious findings), departments, compliance (new evidence check for cloud and server settings, mapped to ISO A.8.9, SOC 2 CC7.1 and NIST PR.PS-01), reports with their own methods section, and the sovereign "where this installation connects" list.
- **Integrations page**: connect AWS (with the three steps to create a read-only key), add a server (commands with the token, shown once), each account and server with its state.
- Files: `src/scanners/aws.ts`, `src/server/agents.ts`, `secrets.ts`, `assess.ts`, `routes/cloud.ts`, `routes/agents.ts`, `agent/lucent-agent.mjs`, migration 9.
- Tests: **98 of 98** (`test/cloud.test.ts`: AWS's signing test cases, a stand-in AWS answering like the real APIs, every check, refused root keys, the key never shown or stored in clear, regions, isolation; `test/agent.test.ts`: every container check, the real agent program against a stand-in Docker Engine, no secrets kept, junk reports cleaned, silent agents, token replacement). Detection benchmark unchanged.
- Not tested against a real AWS account or a real Docker Engine in this environment: both were stand-ins built from the published API formats. Try it on a real account and server before telling customers it is proven.

## Stage 6 (0.25): departments, delegated administration, own-server installations

- **Departments**, nested up to four levels, with people, leads and assets. The Departments page shows each with its leads, people, assets, serious open findings and active incidents (including the departments inside it), and the assets in no department.
- **Members limited to their departments** see only those assets and their findings, incidents, repairs, alerts and activity; anything else answers "not found". The Trust Ledger, compliance and the Bash Cloud integration are for people with access to the whole organisation. Owners and admins are never limited; making someone admin lifts the limit. Shown and switched on the Organisation page.
- **Delegated administration**: a lead (security role or above) adds and removes people in their departments, invites new people straight into them (who arrive limited), creates departments inside, and moves assets between departments they lead. Leads name leads and rename only below themselves. Every change is in the Trust Ledger.
- **Internal addresses refused, as the Trust Centre already said.** Until now only cloud-metadata (link-local) addresses were refused, although the Trust Centre and threat model said all private and internal addresses were. Websites and repositories on loopback, private networks, carrier-grade NAT, link-local and multicast addresses, and names under `.localhost`, `.local` and `.internal`, are now refused unless an installation on its own network sets `LUCENT_ALLOW_INTERNAL=1`. Cloud metadata is always refused.
- **Sovereign mode** (`LUCENT_SOVEREIGN=1`): no site icons from Google, no public advisory database (an internal mirror can be set with `LUCENT_OSV_URL`; without one, each report says the check did not run). The Admin page lists every destination the installation can contact and whether it is on. Lucent Shield has no telemetry.
- **Closed sign-ups admit invited people**, so an installation can be invitation-only.
- **`docs/SOVEREIGN.md`**: installing without internet access on the server, settings, where it connects, advisories, keys, backups (command tested), upgrades, and what is not built yet.
- **Phones**: pages with wide tables no longer scroll sideways; the tables scroll inside their panels.
- Files: `src/server/departments.ts`, `routes/departments.ts`, `sovereign.ts`, migration 8, scoping in every asset, finding, incident and repair route, `isInternalIp`/`isBlockedHost` in `src/scanners/web.ts`, `departmentsView` in `src/ui/workspace.js`.
- Tests: **94 of 94** (`test/departments.test.ts`: limits, delegation, escalation attempts, invitations, moving and deleting, isolation; `test/sovereign.test.ts`: every internal range, the allow switch, metadata always blocked, no advisory calls in sovereign mode, an invitation-only sovereign server). Detection benchmark unchanged: 104 of 104, no false alarms.

## Stage 5 (0.24): compliance evidence

- **32 controls** from ISO/IEC 27001:2022 Annex A (12), SOC 2 security criteria (9), NIST CSF 2.0 (9) and Nigeria's Data Protection Act 2023 (sections 39 and 40), each in plain words.
- **Twelve checks over real records**: two-step login for every member, roles and how many people have admin rights, assets assessed in 30 days, monitoring, repositories and their packages assessed, serious findings fixed on time (critical within 14 days, high within 30), serious findings with someone responsible, detection running, incidents handled (none critical or high left open beyond 7 days), repairs within policy, deployments tracked, and the Trust Ledger intact and exported in the last 90 days. A check with nothing to look at says "no data", never "pass".
- **Statements by people** for what the platform cannot see (access reviews, an incident response plan, which systems hold personal data, a 72-hour breach procedure): owners and admins only, kept with their name, expiring after 90 or 365 days. A statement cannot override a failed check. Controls can be marked not applicable with a reason.
- **Statuses**: evidence supports it, partly, gap, needs a statement, not applicable. Never "compliant"; every page and export says it is not an audit or certification, and names who certifies (accredited bodies for ISO 27001, CPA firms for SOC 2, the NDPC for the NDPA).
- **History and exports**: a summary is kept daily; Markdown and JSON evidence packs include the Trust Ledger head hash, and each export is recorded in the ledger.
- **Compliance page** with a tab per framework, and a panel per control showing its evidence and statements.
- Files: `src/server/compliance.ts`, `routes/compliance.ts`, migration 7, `complianceView` in `src/ui/workspace.js`.
- Tests: Lucent Shield **89 of 89** (`test/compliance.test.ts`: evidence-based gaps, no data never passing, refused attestations on evidence-only controls, role checks, expiry, not applicable, exports in the ledger, no "compliant" anywhere, isolation).

## Stage 4 (0.23): Self-Healer

- **Repairs on Bash Cloud apps**: switch the shield to block, restart, roll back to an earlier version, bring back online, change the shield mode, take offline.
- **Policy engine**: four risk levels; who may approve each; the proposer cannot approve high or critical repairs; assets marked critical need two different approvers and a written recovery plan; low- and medium-risk repairs proposed by Detective can run at once only if the organisation turns that on.
- **Emergency switches**: one per organisation (owners and admins) and one for the whole installation (platform admin), checked again right before anything runs.
- **Every repair is recorded** with a unique id, what started it, the change, the risk, the policy decision and why, approvals, validation, execution (attempts, result), health before and after, and the undo. Every step goes to the Trust Ledger and the incident's timeline.
- **Safe execution**: one repair per app at a time; at most two attempts, only when Bash Cloud could not be reached; a failure never triggers another repair.
- **Bash Cloud's side**: repair requests must be signed with Lucent Shield's key (published at `/.well-known/lucent-signing-key`), fresh and used once; the app's owner must have activated Lucent Shield and turned on "Allow Lucent Shield to carry out approved repairs" on the Security page (off by default); only their own apps; an email after each repair.
- **Detective's suggestions**: attacks getting through in watch mode → block; a failure soon after a deployment → roll back to the version before (with a warning when the error points at a database or another service); an app down with no recent deployment → restart.
- **Remediation page** with the policy, proposals, and each repair's full record; repairs linked from incidents.
- Files: `src/server/healer.ts`, `signing.ts`, `routes/healer.ts`, migration 6; Bash Cloud `src/core/lucent.ts` (`verifyAction`, permission), `/api/lucent/actions` and `/api/lucent/repairs` in `src/server.ts`.
- Tests: Lucent Shield **88 of 88**, including an end-to-end run with the real Bash Cloud (refused without permission, a real rollback with health checks, block and undo, the emergency switch); Bash Cloud **46 of 46**, including forged, replayed, expired and not-allowed requests.

## Stage 3 (0.22): Detective

- **Signals.** Bash Cloud now sends, for people who activated Lucent Shield: successful and failed deployments, crashes, restarts, and every minute a summary of the attacks its shield saw (counts by kind and rule, top sources, samples). Assessments add new critical or high findings, a site that stopped answering, and one that answers again. Every signal is kept, checked and clipped.
- **Rules, not AI.** Attacks: below a threshold they are background noise (kept, counted, no incident); above it, or when any got through in watch mode, or when they target a weakness already found in the app or its repository, an incident opens. Availability: a crash or restarts soon after a deployment point at the new version; a connection error points at a dependency; failed deployments and unreachable sites are explained separately. New serious weaknesses are tied to the deployment before them when there was one.
- **Each incident** has evidence linked to its signals, a confidence with the reason, the probable cause, other explanations, next steps, and whether a person must look. Related signals join one incident. New incidents ring the alert bell and go to the Trust Ledger.
- **People decide.** Only an owner or admin can confirm a security incident, with a reason; resolving a high or critical one needs a note; the rules never overwrite a person's classification.
- Files: `src/server/detective.ts`, `routes/incidents.ts`, migration 5, Incidents page; Bash Cloud `src/core/lucent.ts` (`send`), `src/core/shield.ts` (`since`), event wiring in `src/server.ts`.
- Tests: Lucent Shield **86 of 86**, Bash Cloud **45 of 45**, including noise staying quiet, joining, escalation, crash after deployment, new weakness after deployment, confirmation rules and isolation.

## Stage 2 (0.21): findings you can track

- Every assessment is compared with what is already known for the asset: new problems are opened, known ones keep their status and owner, and ones a successful assessment no longer finds are marked **fixed** with the date. A problem that comes back is reopened, with its history kept. An assessment that could not reach the asset changes nothing.
- People move findings between open, in progress and risk accepted (owners and admins only, with a reason). Nobody can mark a finding fixed by hand.
- Assigning, comments and a full history per finding; status changes, assignments and accepted risks go to the Trust Ledger.
- Findings page with real metrics: open by severity, in progress, fixed in 30 days, average time to fix, oldest open critical or high, unassigned.
- Existing assets' last results became findings on upgrade.
- Files: `src/server/findings.ts`, `routes/findings.ts`, migration 4, Findings page in `src/ui/workspace.js`. Tested end to end in `test/findings.test.ts` (open, line moves, assign, refused manual "fixed", accepted-risk rules, confirmed fix, reopen, isolation).
- Tests: **85 of 85** pass.

## What was inspected

Both codebases in full: Lucent Shield's server, storage, accounts, scanning engine, monitor and UI; Bash Cloud's server, store and migrations, deployer events, billing, shield and UI. Findings are in `ARCHITECTURE-ASSESSMENT.md`.

## What was preserved

The scanning engine (white box, black box, forensics) and its benchmark; accounts, passwords and two-step login; ownership verification (DNS, file, team review); monitoring and alerts; reports; the admin page; every existing `/api/...` endpoint the dashboard uses; the Docker deployment and the `/data` disk; Bash Cloud's deployment, shield, billing and team features.

## What was created

| Piece | Files | Status |
|---|---|---|
| SQLite database with numbered migrations, constraints, one-time import of the old JSON files (kept as backup) | `src/server/db.ts`, `store.ts` | Fully working, tested (`migration.test.ts`) |
| Organisations, five roles, invitations, switching, server-side permission checks, isolation | `access.ts`, `routes/orgs.ts`, UI `workspace.js` | Fully working, tested (`orgs.test.ts`) |
| Trust Ledger: append-only (database triggers), SHA-256 chain, HMAC-signed checkpoints, integrity check, export, page | `ledger.ts`, `routes/ledger.ts` | Fully working, tamper test included (`server.test.ts`) |
| Trials and editions engine: 14 days for everyone, 30 for Bash Cloud, once per person; Community after; Starter, Professional, Business (monthly or yearly), Enterprise, Sovereign, MSSP by contract; Bash Cloud 25% off; all enforced by the server | `plans.ts`, plans drawer | Fully working, tested (`plans.test.ts`) |
| Bash Cloud single sign-on (Ed25519, 2-minute single-use messages, no passwords between products) | Bash Cloud `src/core/lucent.ts`; Lucent `bashcloud.ts`, `routes/auth.ts` | Fully working, tested on both sides |
| Signed deployment events with a retrying outbox (Bash Cloud) and idempotent, replay-proof handling (Lucent Shield) | same | Fully working, tested |
| "Your application is live" card, Security page, activate buttons (Bash Cloud) | Bash Cloud `src/ui/app.js` | Working, checked in a browser |
| "Let's protect your application" flow with real step results | `routes/integrations.ts`, `workspace.js` | Working, checked in a browser |
| Integrations page with honest states | `routes/integrations.ts` | Working |
| Security and Trust Centre | `src/ui/trust.html` | Published at `/trust`; verified claims only |
| Server split into modules | `http.ts`, `sessions.ts`, `routes/*` | Done |
| Documents | `docs/` | Architecture assessment, API, threat model, this report |

## What was modified

`server.ts` (now wiring only), `store.ts` (rewritten over SQLite, same method names where possible), `monitor.ts` (organisation-aware, runs queued first assessments, pauses monitoring when a trial ends), `plans.ts` (rewritten), the dashboard (organisation switcher, new pages, role-aware buttons, plans drawer), About pages of both products, the README. Bash Cloud `server.ts` gained the signing-key endpoint, sign-on, the event outbox hook and `/api/security`.

## Partially implemented

- **Payments** (scheduled last, by decision): the prices and the rules are enforced, but there is no checkout. The platform admin switches an edition on after payment; the server works out and records the amount.
- **Application inventory**: apps, sites and repositories with Bash Cloud hosting and deployment details. No cloud resource, container, database or API inventory.
- **Organisation hierarchy**: one level (organisations). No business units or departments yet.
- **Educational animations**: the existing guided video was not updated for organisations, the ledger or the Bash Cloud flow.

## Needs outside credentials or setup

- `LUCENT_BASHCLOUD_URL` on Lucent Shield and `BASHCLOUD_LUCENT_SHIELD_URL` on Bash Cloud, to link the two (both must be redeployed).
- `LUCENT_LEDGER_KEY` (recommended) for the ledger's signing key.
- `LUCENT_PAYSTACK_SECRET_KEY`, and the webhook address set in the Paystack dashboard, to take payments online.

## Not implemented (later stages)

God-Eye cloud discovery and topology, Virtual Lab, Sentinel, Fortress, Continuity, Command, the Governance and Policy Centre, change management, the executive view, SDKs, agents, mutual TLS, OIDC with outside identity providers, the Sovereign installation, PostgreSQL, Next.js and Fastify. Nothing on the dashboard pretends these exist; the Integrations page marks the outside ones as **Planned**.

## Known security limitations

- The Trust Ledger is tamper-evident, not tamper-proof: someone controlling the whole server could rewrite it with its key. Regular exports kept elsewhere close the gap.
- The database file is not encrypted by Lucent Shield itself; it relies on the disk.
- Sessions live in memory: a restart signs everyone out (safe, but inconvenient).
- Bash Cloud's public key is fetched over HTTPS unless pinned with `LUCENT_BASHCLOUD_PUBLIC_KEY`; pinning is recommended in production.
- Lucent Shield trusts a signed Bash Cloud message that the person owns the app it names. A compromised Bash Cloud could therefore vouch for apps; it still cannot read other organisations' data.

## Test results

- Lucent Shield: **84 of 84** automated tests pass (`npm test`), including tenant isolation by changing ids, role escalation attempts, forged, expired, misdirected and replayed Bash Cloud messages, ledger tampering, trial abuse by re-creating an account, and the upgrade from JSON files.
- Detection benchmark: **104 of 104** planted issues found, **0** false alarms (`npm run bench`).
- Bash Cloud: **44 of 44** tests pass, including sign-on signatures and the event retry.
- Type check: clean.

## Deploying

1. Push both repositories (done).
2. Bash Cloud: add `BASHCLOUD_LUCENT_SHIELD_URL=<Lucent Shield address>`, redeploy.
3. Lucent Shield: add `LUCENT_BASHCLOUD_URL=<Bash Cloud address>` and `LUCENT_LEDGER_KEY=<long random secret>`; keep `TRUST_PROXY=1`, `LUCENT_ADMIN_EMAIL`, `LUCENT_ADMIN_PASSWORD`; redeploy. The data disk must stay mounted at `/data`.
4. The first start imports the old data into `lucent.db` and keeps the old files in `json-backup-<date>/`. Rollback: see the README.
5. Check: Lucent Shield → Integrations shows **Connected**; Trust Ledger → **Check integrity** shows **Intact**.
