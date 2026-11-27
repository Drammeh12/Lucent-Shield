# Lucent Shield API

All responses are JSON. Errors look like `{ "error": "plain words", "code": "optional_code" }`.
Signed-in requests use the `ls` session cookie. Changes (anything but GET) must come from Lucent Shield's own page (Origin check). Until two-step login is set up, only the account endpoints work (others answer 403 with `code: "2fa_required"`).

New endpoints are versioned under `/api/v1/`. The older `/api/...` endpoints used by the dashboard keep working unchanged.

Status codes: 400 bad input, 401 not signed in or bad signature, 402 plan limit (`code: "plan_limit"`), 403 not allowed (`code: "forbidden"` for a role), 404 not found (also for other organisations' records), 409 conflict, 429 too many attempts.

## Sign-in and account

| Method and path | What it does |
|---|---|
| `GET /api/auth` | Who is signed in, their organisation, role, permissions, organisations, waiting invitations, and any app waiting from Bash Cloud |
| `POST /api/signup` | `{name, email, password}`. Creates the person, their personal workspace and (once per person) a 14-day trial |
| `POST /api/login` | `{email, password}`. Answers `{needCode, ticket}` when two-step login is on |
| `POST /api/login/code` | `{ticket, code}`: authenticator code or recovery code |
| `POST /api/logout` | Ends the session |
| `POST /api/account/2fa/start`, `/enable`, `/disable` | Set up, confirm, or move two-step login |
| `POST /api/account/delete` | `{password, code, confirm: "DELETE"}` |
| `POST /api/v1/sso/bashcloud` | `{token}`: a signed sign-on message from Bash Cloud. Creates or signs in the account, starts the 30-day trial once per person, or answers `{needLink}` when a password account with that email exists |

## Overview and search

| Method and path | Permission | What it does |
|---|---|---|
| `GET /api/v1/overview` | view | Assets (total, monitored, added in 7 days, health, by kind), the share of assessed assets without open critical or high findings (null before any assessment), findings, incidents, repairs (success share, null without repairs), last assessment and next monitoring check, agents, compliance summaries and Trust Ledger size (whole-organisation members only), a feed and recent activity. Limited to the person's departments |
| `GET /api/v1/search?q=` | view | Up to 6 matching assets, findings and incidents each (at least 2 characters), limited to what the person may see |

## Organisations

| Method and path | Permission | What it does |
|---|---|---|
| `GET /api/orgs` | member | Your organisations and roles |
| `POST /api/orgs` | any account | `{name}`. Creates a team organisation, you as owner |
| `POST /api/orgs/switch` | member | `{orgId}` |
| `PATCH /api/orgs/current` | org.manage | `{name}` |
| `DELETE /api/orgs/current` | org.delete | `{confirm: <name>}` |
| `GET /api/orgs/current/members` | member | Members, invitations (for managers), roles you may give |
| `POST /api/orgs/current/invites` | members.manage | `{email, role}` |
| `DELETE /api/orgs/current/invites/:id` | members.manage | |
| `POST /api/invites/:id/accept`, `/decline` | the invited email | |
| `PATCH /api/orgs/current/members/:userId` | members.manage | `{role}`. Never your own. Or `{scoped: true or false}`: limit a member to their departments, or give whole access (never owners or admins) |
| `DELETE /api/orgs/current/members/:userId` | members.manage, or yourself to leave | |

## Departments

Departments nest up to four levels. A member limited to their departments (`scoped`) sees only the assets of their departments and the ones below them, and only those assets' findings, incidents, repairs, alerts and activity; other ids answer 404. Organisation-wide pages (Trust Ledger, compliance, the Bash Cloud integration) answer 403 with `code: "department_scope"`. Owners and admins always see everything. `GET /api/auth` returns `departments: {limited, member, leads, forAssets}`.

A lead (security role or above) may, in departments they lead: add and remove members, invite new people (viewer, auditor or security, never above their own role; they arrive limited to that department), create departments inside, and move assets between departments they lead. Leads name leads, and rename, only below their own departments. Only owners and admins create top-level departments, delete them, limit people or change roles.

| Method and path | Who | What it does |
|---|---|---|
| `GET /api/v1/departments` | member | Departments you may see, each with people, its assets and, including the ones inside it, assets, open findings by severity and active incidents; your places; unassigned assets (whole-access members) |
| `POST /api/v1/departments` | owner, admin, or a lead (inside their department) | `{name, parentId?}` |
| `PATCH /api/v1/departments/:id` | owner, admin, lead of a department above | `{name}` |
| `DELETE /api/v1/departments/:id` | owner or admin | Refused while departments are inside it; its assets and waiting invitations move to the department above (or none) |
| `POST /api/v1/departments/:id/members` | owner, admin, lead | `{userId, lead?}` (an existing member) |
| `DELETE /api/v1/departments/:id/members/:userId` | owner, admin, lead; anyone for themselves | |
| `POST /api/v1/departments/:id/invites` | owner, admin, lead | `{email, role}` |
| `POST /api/v1/departments/assign` | owner, admin, lead (between their departments) | `{assetId, departmentId}`; null (owners and admins) for no department |

`POST /api/assets` takes an optional `departmentId`; members limited to departments must give one of theirs.

## Assets, scans and reports

| Method and path | Permission | What it does |
|---|---|---|
| `GET /api/assets` | view | Assets (without findings), unread alerts, and the plan with every price for this organisation |
| `POST /api/assets` | assets.write | `{name, kind: repo or web, target, authorized}` |
| `GET /api/assets/:id` | view | One asset with its findings |
| `POST /api/assets/:id/verify` | assets.write | Checks the DNS record or file |
| `POST /api/assets/:id/verify-request` | assets.write | `{note, contact}`: asks for a review by a person |
| `POST /api/assets/:id/scan` | assets.write | `{authorized: true}`. Runs one assessment |
| `POST /api/assets/:id/monitor` | assets.write | `{on, authorized}` |
| `GET /api/assets/:id/report?format=html,md,json` | view | Assessment report (recorded in the ledger) |
| `DELETE /api/assets/:id` | assets.write | |
| `GET /api/activity`, `GET /api/alerts`, `POST /api/alerts/read-all` | view | |

## Findings

A finding is opened by an assessment, worked on by people, and marked fixed only when a later assessment no longer finds it (then reopened if it comes back). Informational notes are not tracked.

| Method and path | Permission | What it does |
|---|---|---|
| `GET /api/v1/findings?status=&severity=&asset=&assignee=&q=&limit=&offset=` | view | Worst and oldest first. `status`: `active` (default: open and in progress), `open`, `in_progress`, `accepted`, `fixed`, `all`. `assignee`: a user id, `me` or `none` |
| `GET /api/v1/findings/metrics` | view | Open by severity, in progress, fixed in 30 days, average days to fix (last 90 days), oldest open critical or high, unassigned |
| `GET /api/v1/findings/:id` | view | The finding with its full history |
| `PATCH /api/v1/findings/:id` | assets.write | `{status: open, in_progress or accepted, reason}` (accepting needs owner or admin and a reason), and/or `{assigneeId}` (a member, or null) |
| `POST /api/v1/findings/:id/comments` | any role but viewer | `{text}` |

## Incidents (Detective)

Signals from Bash Cloud (`deploy.succeeded`, `deploy.failed`, `app.crashed`, `app.restarted`, `shield.attacks`) and from assessments (`scan.new_serious`, `scan.unreachable`, `scan.recovered`) are stored and run through fixed rules. Below the attack threshold (25 blocked requests, or 5 from one source, in a summary, with none let through, no password guessing and no matching open weakness) nothing is opened. Related signals within 6 hours join the open incident for the same asset and rule.

| Method and path | Permission | What it does |
|---|---|---|
| `GET /api/v1/incidents?status=active,open,investigating,resolved,all` | view | Worst and most recent first |
| `GET /api/v1/incidents/metrics` | view | Active by severity, attacks blocked and signals in 24 hours, average hours to resolve (90 days), and the classification names |
| `GET /api/v1/incidents/:id` | view | The incident, its diagnosis (evidence, confidence, probable cause, alternatives, next steps, human review), timeline and raw signals |
| `PATCH /api/v1/incidents/:id` | assets.write | `{status, classification, note}`. Confirming a security incident needs owner or admin and a note; resolving a high or critical one needs a note. A person's classification is never overwritten by the rules |

Classifications: `normal_load`, `application_defect`, `configuration_mistake`, `infrastructure_failure`, `suspicious_activity`, `confirmed_incident` (people only), `inconclusive`.

## Remediation (Self-Healer)

Repairs on apps hosted on Bash Cloud: `shield.block` and `restart` (low risk), `rollback` (`{commit}`), `start` and `shield.set` (`{mode}`) (medium), `isolate` (high). Any repair on an asset marked critical is critical risk. Low: one approval (owner, admin or security) unless the policy lets Detective's low-risk proposals run at once. Medium: one owner or admin, unless the policy allows. High: one owner or admin who is not the proposer. Critical: two different owners or admins, not the proposer, plus a recovery plan. Detective proposes repairs for incidents it can act on.

| Method and path | Permission | What it does |
|---|---|---|
| `GET /api/v1/automation` | view | The policy (`enabled`, `autoLow`, `autoMedium`, `criticalAssets`), whether the installation-wide switch is off, and the actions |
| `PATCH /api/v1/automation` | owner or admin | Change the policy. `{enabled: false}` is the organisation's emergency switch |
| `GET /api/v1/remediations?status=&incident=` | view | |
| `GET /api/v1/remediations/:id` | view | Full record: params, reason, policy decision, approvals, recovery plan, validation, execution, health before and after, undo, timeline |
| `POST /api/v1/remediations` | assets.write | `{assetId, action, params, reason, incidentId?, recoveryPlan?}`. The same waiting proposal is never created twice |
| `POST /api/v1/remediations/:id/approve` | per the policy | `{recoveryPlan?}`. Runs it when enough approvals are in |
| `POST /api/v1/remediations/:id/reject`, `/cancel` | assets.write | `{reason?}` |
| `POST /api/v1/remediations/:id/undo` | assets.write | Proposes the reverse of a finished repair, under the same policy |
| `POST /api/admin/automation` | platform admin | `{enabled}`: the installation-wide emergency switch |
| `GET /.well-known/lucent-signing-key` | anyone | Lucent Shield's public Ed25519 key, used by Bash Cloud to check repair requests |

Repair requests to Bash Cloud (`POST <Bash Cloud>/api/lucent/actions`) are `ls1.<base64url JSON>.<signature>` with `{iss: "lucent-shield", aud: "bashcloud", typ: "action", iat, exp, jti, sub, serviceId, action, params, remediation, risk}`, valid at most 5 minutes and used once. Bash Cloud also requires that the app's owner activated Lucent Shield and turned on "Allow Lucent Shield to carry out approved repairs", and emails the owner after each repair.

## Compliance evidence

Controls from ISO/IEC 27001:2022 (`iso27001`), SOC 2 (`soc2`), NIST CSF 2.0 (`nistcsf`) and Nigeria's Data Protection Act 2023 (`ndpa`). Each control's status comes from checks over the organisation's own records, plus, for some controls, a statement by an owner or admin that expires. Statuses: `met` (evidence supports it), `partly`, `gap`, `attestation_needed`, `not_applicable`. There is no "compliant" status: this is evidence, not an audit or a certification.

| Method and path | Permission | What it does |
|---|---|---|
| `GET /api/v1/compliance?framework=` | view | Every control with its status, evidence (each check `pass`, `partial`, `fail` or `no_data` with the reason), statements, a summary, daily history and the disclaimer |
| `POST /api/v1/compliance/statements` | owner or admin | `{controlId, kind: attestation or not_applicable, text}`. Text of at least 15 characters is kept as evidence. Attestations only on controls that ask for one; they expire (90 days for access reviews, 365 otherwise) |
| `DELETE /api/v1/compliance/statements` | owner or admin | `{controlId, kind}`: withdraws it |
| `GET /api/v1/compliance/export?framework=&format=md or json` | ledger.read | Evidence pack with the Trust Ledger head hash; recorded in the ledger as `compliance.exported` |

## Trust Ledger

| Method and path | Permission | What it does |
|---|---|---|
| `GET /api/v1/ledger?limit=&before=&action=` | ledger.read | Entries, newest first, paged by `before` (an entry number) |
| `POST /api/v1/ledger/verify` | ledger.read | Recomputes every hash and checkpoint signature |
| `GET /api/v1/ledger/export` | ledger.read | Entries with hashes (and checkpoints for a full export) |
| `POST /api/v1/ledger/checkpoint` | platform admin | Signs the head now |

The platform admin adds `?scope=all` to see the whole installation.

## Cloud accounts (AWS)

Read-only review with an access key the owner creates (an IAM user with only the AWS managed policy SecurityAudit). The key is encrypted with AES-256-GCM (`LUCENT_SECRETS_KEY`, or `secrets.key` in the data directory), bound to the asset, and never returned. Root user keys are refused. Assessments use the normal `POST /api/assets/:id/scan` and monitoring.

| Method and path | Permission | What it does |
|---|---|---|
| `POST /api/v1/cloud/aws` | assets.write | `{accessKeyId, secretAccessKey, sessionToken?, name?, regions?, departmentId?, authorized: true}`. Asks AWS who the key belongs to (`sts:GetCallerIdentity`); one connection per account per organisation |
| `POST /api/v1/cloud/:assetId/credentials` | assets.write | Replace the key; it must belong to the same account |
| `GET /api/v1/cloud/aws/setup` | assets.write | Whether roles can be used here, Lucent Shield's AWS account, this organisation's external ID (made once, never chosen by a customer), the trust policy and a CloudFormation template |
| `POST /api/v1/cloud/aws/role` | assets.write | `{roleArn, name?, regions?, departmentId?, authorized: true}`. Steps into the role once to prove it works and confirms the account; stores no secret |
| `POST /api/v1/cloud/:assetId/role` | assets.write | `{roleArn}`: moves a key-based account to a role in the same account, then deletes the stored key |

With a role, every assessment calls `sts:AssumeRole` with this organisation's external ID for one-hour credentials, signed by the installation's own identity (`LUCENT_AWS_ACCESS_KEY_ID`).
| `PATCH /api/v1/cloud/:assetId` | assets.write | `{regions}` (empty for every enabled region) |

Checks: root user MFA and access keys, password policy, console users without MFA, active keys older than 90 days, security groups open to the internet (all traffic, or SSH, RDP, database and other admin ports), default EBS encryption, public buckets (policy or ACL), buckets without Block Public Access, a logging multi-region CloudTrail trail. A check the key may not make is listed in `cloud.aws.not-permitted`, never counted as passed. Requests are signed with SigV4 (tested against AWS's published test suite).

## Cloud accounts (Azure and Google Cloud)

| Method and path | Permission | What it does |
|---|---|---|
| `POST /api/v1/cloud/azure` | assets.write | `{tenantId, clientId, clientSecret, subscriptionId?, name?, departmentId?, authorized: true}`. Signs in (client credentials, scope `https://management.azure.com/.default`) and lists the subscriptions it can see; with more than one and none chosen, answers 409 with `subscriptions` |
| `POST /api/v1/cloud/gcp` | assets.write | `{key, name?, departmentId?, authorized: true}`: the whole service account JSON key. Signs a token request (RS256, scope `cloud-platform.read-only`) and checks it can see the project |
| `POST /api/v1/cloud/:assetId/credentials` | assets.write | Azure: new `{tenantId, clientId, clientSecret}` that can see the same subscription. Google Cloud: a new `{key}` for the same project |

Azure checks (Resource Manager, GET only): network security groups open to the internet (all ports, or admin and database ports), storage accounts allowing public blobs, plain HTTP or old TLS, SQL servers open to every address or to all of Azure, key vaults without purge protection, more than three subscription Owners, no Defender plan, the activity log not exported. Google Cloud checks: project roles granted to everyone, service accounts with Owner or Editor, personal email owners, Data Access logs off, firewall rules open to the internet, public buckets, buckets without public access prevention or with ACLs, user-managed keys older than 90 days, Cloud SQL open to every address or without SSL. Checks the access may not make are listed as not checked.

## Clouds without secrets (workload identity federation)

When `LUCENT_PUBLIC_URL` is HTTPS, Lucent Shield publishes `/.well-known/openid-configuration` and `/.well-known/jwks.json` and signs ten-minute RS256 tokens with `sub: lucent:org:<organisation id>`.

| Method and path | Permission | What it does |
|---|---|---|
| `GET /api/v1/cloud/federation` | assets.write | Whether it is available, the issuer, this organisation's subject, and the Azure audience (`api://AzureADTokenExchange`) |
| `POST /api/v1/cloud/azure` with `federated: true` | assets.write | `{tenantId, clientId, subscriptionId?}`: the app registration has a federated credential for the issuer and subject. Signs in with `client_assertion`; nothing secret is stored |
| `POST /api/v1/cloud/gcp` with `federated: true` | assets.write | `{projectId, provider, serviceAccount}`: a workload identity pool's OIDC provider trusts the issuer; the subject may impersonate the read-only service account. Exchanges the token at `sts.googleapis.com`, then `generateAccessToken` for one hour |

## Application SDKs

| Method and path | Who | What it does |
|---|---|---|
| `POST /api/v1/assets/:id/app-key` | assets.write | A key for a website or repository's app (`lsk_…`), shown once, stored as a hash; replaces any earlier key. `GET` says whether one exists and when it was last used; `DELETE` removes it |
| `POST /api/v1/sdk/events` | the SDK (`Authorization: Bearer lsk_…`) | A summary: counts of failed and successful sign-ins, refused requests and errors, the busiest addresses (with hashed account counts), up to 5 error kinds and 10 samples (path without query). At most 12 a minute per app |
| `GET /sdk/lucent-shield.mjs`, `GET /sdk/lucent_shield.py`, `GET /sdk/lucentshield.go`, `GET /sdk/LucentShield.java` | anyone | The SDKs (Node.js 18+, Python 3.8+, Go 1.18+, Java 11+), one file each, no packages |

Detective opens an incident for 20 or more failed sign-ins, or 10 from one address, or one address trying 5 or more accounts (high when a sign-in then succeeds from it); for 30 refused requests, or 15 from one address; for 25 or more errors (high from 100, linked to a deployment in the 2 hours before).

## Billing (Paystack)

| Method and path | Who | What it does |
|---|---|---|
| `GET /api/v1/billing` | anyone in the organisation | `{online, currencies, canPay, payments}`: whether online payment is on, and the payment history (owners only) |
| `POST /api/v1/billing/checkout` | billing (owners) | `{plan, cycle, periods, currency}` with periods 1, 2, 3, 6 or 12. The server works out the price (Bash Cloud discount, a year is 10 months), records a pending payment and returns Paystack's checkout address `{url, reference, amount, currency}` (amount in kobo or cents). 10 per organisation per 10 minutes |
| `POST /api/v1/billing/verify` | billing (owners) | `{reference}`: after the return from Paystack, the server asks Paystack about the payment and applies it if it succeeded |
| `POST /api/v1/billing/paystack` | Paystack | The webhook. Refused unless `x-paystack-signature` is the HMAC-SHA512 of the body with the secret key. On `charge.success` the plan switches on if the reference, amount and currency match what was asked for |

Each payment switches a plan on once, whichever of the webhook or the return arrives first, and adds to the time left on the same edition. A payment for a different amount or currency is recorded as a mismatch in the Trust Ledger and switches nothing on.

## Servers (Docker agent)

| Method and path | Who | What it does |
|---|---|---|
| `POST /api/v1/agents` | assets.write | `{name, departmentId?, authorized: true}`. Creates the server (it counts as a monitored asset) and returns its token once, with the commands to run the agent |
| `POST /api/v1/agents/:assetId/token` | assets.write | A new token; the old one stops working |
| `POST /api/v1/agent/report` | the agent (`Authorization: Bearer lsa_…`) | The report. At most 6 a minute per server; refused when the organisation's plan has ended. Answers `{intervalSec}` |
| `GET /agent/lucent-agent.mjs` | anyone | The agent program (Node.js 18+, no packages) |
| `GET /agent/kubernetes.yaml` | anyone | The cluster manifest: a namespace, a read-only ClusterRole (get and list on pods, services, namespaces, network policies and cluster role bindings; never secrets or config maps), and the agent as a non-root pod with a read-only filesystem. `POST /api/v1/agents` takes `platform: "kubernetes"` and answers with the kubectl commands |

In a cluster (or with `KUBERNETES_API_URL`, e.g. through `kubectl proxy`), the agent reports per pod only: namespace, name, owner, host network, PID and IPC, hostPath paths, run-as user and non-root, and per container its image, privileged, run-as settings, privilege escalation and added capabilities; services' type and ports; namespaces; which namespaces have network policies; cluster role bindings' role and subjects. Never environment variables, secrets, config maps or annotations. Pods in kube-system and the agent's namespace are not checked.

The agent reads `/version`, `/info`, `/containers/json`, `/containers/{id}/json` and `/images/json` from the Docker Engine API and sends only: host name, OS, kernel, Docker version, security options; per container its name, image, state, privileged, user, network and PID mode, added capabilities, security options, mounts (source, destination, writable), published ports, restart count and image age; and the number of images. The server keeps only those fields, clipped, and runs the checks itself. A server whose agent has not reported for three intervals raises one alert until it reports again.

## Integrations

| Method and path | Who | What it does |
|---|---|---|
| `GET /api/v1/integrations` | member | Bash Cloud connection state and the state of every other integration (available, planned) |
| `POST /api/v1/integrations/bashcloud/integrate` | assets.write | Connects the app brought from Bash Cloud: checks the connection and the deployment, registers the app, records the permission, runs the first assessment, turns on monitoring. Returns each step as it happened |
| `POST /api/v1/integrations/bashcloud/later` | member | Forgets the waiting app |
| `POST /api/v1/integrations/bashcloud/events` | Bash Cloud (signature) | Body: the signed message. `deploy.succeeded` registers or updates the app; repeats answer `{duplicate: true}`; events for people not yet linked wait (202) |

### Bash Cloud messages

`bc1.<base64url JSON>.<base64url Ed25519 signature over "bc1.<base64url JSON>">`, with
`{iss: "bashcloud", aud: "lucent-shield", typ: "sso" or "event", iat, exp, jti, sub, email, email_verified, name, app?: {id, slug, name, url, domains, repo, branch, commit, deployedAt}, event?: {type}}`.
Sign-on messages live at most 5 minutes, events 10; each `jti` is accepted once.

## Platform admin

`GET /api/admin/overview`, `POST /api/admin/plan` (`{orgId, plan, cycle, periods}`; the server works out the price), `POST /api/admin/verify/:assetId` (`{approve, reason}`), `GET /api/admin/audit.json`, `GET /api/admin/oidc` (which token keys are published), `POST /api/admin/oidc/rotate` (`{atOnce}`: replace the key; normally it starts signing an hour later).
