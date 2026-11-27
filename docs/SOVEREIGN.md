# Running Lucent Shield on your own servers

This guide is for an organisation that wants Lucent Shield inside its own data centre or private cloud: a bank, a government agency, a telecom. Its data stays on its own disks, it holds its own keys, and the installation does not call services outside its control.

It describes what works today in version 0.33. Where something is not built yet, it says so.

## What you get

- The whole product on one server you run: assessments, monitoring, findings, Detective incidents, compliance evidence, departments, the Trust Ledger.
- One data directory holding everything: the database (`lucent.db`) and, unless you supply them from your own secret store, the keys.
- **Sovereign mode** (`LUCENT_SOVEREIGN=1`): Lucent Shield makes no outside calls of its own. The admin page lists every destination the installation can contact and whether it is on.
- Lucent Shield sends no usage data, analytics or telemetry anywhere, in any mode.

## What it does not do yet

Read this before you promise anything to your own security team.

- **No high availability.** It is one process with a SQLite database. If the server stops, Lucent Shield stops. PostgreSQL support and running several copies are on the roadmap, not built.
- **No hardware security module or cloud key-management integration.** Keys come from environment variables or files (see *Keys*). You can feed the variables from your own secret store, but Lucent Shield does not talk to an HSM itself.
- **No key rotation.** Changing the ledger key today means the old checkpoints can no longer be checked with the new key. Export the ledger before any change.
- **No offline vulnerability database is shipped.** In sovereign mode, dependencies are checked against published advisories only if you provide a mirror (see *Dependency advisories*). Otherwise each report says the check did not run.
- **Clouds without secrets need a public address.** Azure and Google Cloud must reach Lucent Shield's published key, so an installation that is not reachable from the internet connects them with a read-only key instead.
- **No single sign-on with your identity provider** (Active Directory, Entra ID, Okta). People sign in with an email, a password and an authenticator app. SAML and OIDC are planned.
- **No automatic updates.** You install new versions yourself, which is what most sovereign installations want anyway.
- **No email verification.** Lucent Shield does not send email. With sign-ups closed, only invited addresses can create accounts, but whoever signs up first with an invited address gets that account. Invite people when they are ready to sign up, and check the member list afterwards.
- **Repairs (Self-Healer) need Bash Cloud.** Without Bash Cloud, Detective still analyses what it sees, but there is nothing for it to repair.

## Requirements

- A Linux server with Docker, 2 CPU cores, 2 GB of memory and 10 GB of disk to start. Large repositories take more memory while they are assessed.
- A persistent disk for the data directory, included in your backups.
- A TLS-terminating reverse proxy you already trust (nginx, HAProxy, your load balancer) in front of it.
- Network reach to the sites and Git servers you want to assess, and nothing else.

## Install without internet access on the server

The image is built where there is internet access, then carried in.

On a machine with internet access:

```bash
git clone https://github.com/Drammeh12/Lucent-Shield
cd Lucent-Shield
git checkout <the commit you reviewed and approved>
docker build -t lucent-shield:0.33.0 .
docker save lucent-shield:0.33.0 | gzip > lucent-shield-0.33.0.tar.gz
sha256sum lucent-shield-0.33.0.tar.gz > lucent-shield-0.33.0.tar.gz.sha256
```

Carry both files in through your normal transfer process, then on the server:

```bash
sha256sum -c lucent-shield-0.33.0.tar.gz.sha256
gunzip -c lucent-shield-0.33.0.tar.gz | docker load
```

## Run it

```bash
docker run -d --name lucent-shield --restart unless-stopped \
  -p 127.0.0.1:4600:4600 \
  -v /srv/lucent-data:/data \
  -e LUCENT_SOVEREIGN=1 \
  -e LUCENT_PUBLIC_URL=https://lucent.yourbank.internal \
  -e TRUST_PROXY=1 \
  -e LUCENT_ADMIN_EMAIL=security-admin@yourbank.example \
  -e LUCENT_ADMIN_PASSWORD='a long password used once' \
  -e LUCENT_LEDGER_KEY="$(cat /run/secrets/lucent_ledger_key)" \
  -e LUCENT_SIGNUPS=closed \
  -e LUCENT_LIMITS=off \
  -e LUCENT_ALLOW_INTERNAL=1 \
  lucent-shield:0.33.0
```

What each setting is for:

| Setting | Why |
|---|---|
| `LUCENT_SOVEREIGN=1` | No outside calls of Lucent Shield's own: no site icons from Google, and no public advisory database |
| `LUCENT_PUBLIC_URL`, `TRUST_PROXY=1` | Secure cookies behind your HTTPS proxy |
| `LUCENT_ADMIN_EMAIL`, `LUCENT_ADMIN_PASSWORD` | The platform administrator. The password is needed only to create that account; remove it afterwards |
| `LUCENT_LEDGER_KEY` | Signs the Trust Ledger's checkpoints. Supply it from your secret store (see *Keys*) |
| `LUCENT_SIGNUPS=closed` | Only the administrator and people invited into an organisation can create accounts |
| `LUCENT_LIMITS=off` | No plan limits: the installation is licensed as a whole |
| `LUCENT_ALLOW_INTERNAL=1` | Lets the installation assess systems on your private network. Leave it off if you only assess public sites. Cloud metadata addresses stay blocked either way |

Then:

1. Open the address, sign up with the admin email and set up two-step login. It is compulsory for everyone.
2. Remove `LUCENT_ADMIN_PASSWORD` and restart.
3. Open **Admin**. *Where this installation connects* should show every outside service as **Off**.
4. Create the organisation, then departments on the **Departments** page, and invite people. Limit them to their departments where needed.
5. Open **Trust Ledger** and press **Check integrity**. It should say **Intact**.

## Where it connects

With `LUCENT_SOVEREIGN=1` and nothing else configured, the installation contacts only:

- the websites and Git servers your members add as assets, read-only, once ownership is proven;
- your Git server's own address for each repository it clones.

Each of these is off unless you set it:

| Destination | Turned on by | What is sent |
|---|---|---|
| Your advisory mirror | `LUCENT_OSV_URL` | Package names and versions from the repositories you assess. Never code |
| Bash Cloud | `LUCENT_BASHCLOUD_URL` | Sign-on, deployment events, approved repairs |
| Azure and Google Cloud APIs (login.microsoftonline.com, management.azure.com, oauth2.googleapis.com, *.googleapis.com) | A member connecting a subscription or project | Read-only calls with the access they gave |
| AWS APIs | A member connecting an AWS account | Read-only calls with that account's own key, or through its read-only role using this installation's AWS identity (`LUCENT_AWS_ACCESS_KEY_ID`) |
| An alert webhook | `LUCENT_ALERT_WEBHOOK` | Alert text: asset name and what changed |
| Online payment (Paystack) | `LUCENT_PAYSTACK_SECRET_KEY` | The payer's email, the amount and a reference. Most sovereign installations are paid by agreement and leave this off |
| github.com | `LUCENT_GITHUB_TOKEN` | Cloning the administrator's private repositories |

Internal addresses: by default Lucent Shield refuses to fetch loopback, private-network (10/8, 172.16/12, 192.168/16), carrier-grade NAT, link-local and multicast addresses, and names ending in `.localhost`, `.local` or `.internal`. It refuses a name if any of its DNS answers is internal. `LUCENT_ALLOW_INTERNAL=1` lifts this for your own network. Cloud instance metadata (`169.254.169.254`, `metadata.google.internal`) is always refused.

## Dependency advisories

Lucent Shield checks the packages a repository uses against the OSV vulnerability database. In sovereign mode it never calls the public service. You have three choices:

1. **Run a mirror** and set `LUCENT_OSV_URL` to it. Lucent Shield uses two endpoints, `POST /v1/querybatch` and `GET /v1/vulns/{id}`, the same as the public OSV API. OSV publishes its full database for download, and its server code is open source, but Bash Lucent does not ship or support a mirror yet.
2. **Allow only `api.osv.dev`** through your firewall and set `LUCENT_OSV_URL=https://api.osv.dev`. Only package names and versions leave, never code.
3. **Leave it off.** Every repository report then contains *Dependencies not checked for known vulnerabilities*, so nobody mistakes a skipped check for a clean result. The compliance page counts repository assessments, but this note stays in each report.

## Keys

| Key | What it protects | Where it comes from |
|---|---|---|
| Ledger key | The signed checkpoints of the Trust Ledger | `LUCENT_LEDGER_KEY`, or else a file `ledger.key` created in the data directory |
| Secrets key | Cloud access keys members enter | `LUCENT_SECRETS_KEY`, or else `secrets.key` in the data directory |
| Signing key (Ed25519) | Repair requests to Bash Cloud | `LUCENT_SIGNING_KEY`, or else `signing.key` in the data directory. Unused without Bash Cloud |

Recommended: generate the ledger key in your secret store (at least 32 random bytes, for example `openssl rand -base64 48`), pass it as an environment variable, and do not keep it on the data disk. Someone with both the database and the key could rewrite history, so keep them apart, and export the ledger regularly to storage the Lucent Shield server cannot write to.

## Backups and restore

Everything is in the data directory. With the server running, take a consistent copy of the database:

```bash
docker exec lucent-shield node -e "const { DatabaseSync } = require('node:sqlite'); new DatabaseSync('/data/lucent.db').exec(\"VACUUM INTO '/data/backup.db'\")"
mv /srv/lucent-data/backup.db /your/backup/place/lucent-$(date +%F).db
```

The `mv` runs on the host, where `/srv/lucent-data` is the data directory you mounted. Move the copy off the server. To restore, stop the container, put the copy back as `lucent.db`, keep the same ledger key, start it, and check the ledger's integrity. Test a restore before you rely on it.

## Upgrading

1. Read the release notes and export the Trust Ledger.
2. Back up the data directory.
3. Load the new image the same way and start it with the same settings and data directory. Database changes run once, at start.
4. Check **Admin** (version, outside services) and the ledger's integrity.

To go back, stop the new version, restore the backup taken in step 2, and start the old image.

## Checking the claims yourself

- **Outside calls:** watch the server's outbound traffic at your firewall for a day of normal use. With sovereign mode on and nothing optional configured, you should see only the assets you assessed.
- **Code:** the source is in the repository. Outside calls are made in `src/scanners/dependencies.ts` (advisories), `src/server/server.ts` (site icons, off in sovereign mode), `src/server/bashcloud.ts`, `src/server/plans.ts` and `src/server/healer.ts` (Bash Cloud, only with `LUCENT_BASHCLOUD_URL`), `src/server/monitor.ts` (the webhook), and `src/server/payments.ts` (Paystack, only with `LUCENT_PAYSTACK_SECRET_KEY`). The scanners only contact the asset being assessed.
- **Tests:** `npm test` includes checks that internal addresses are refused and that sovereign mode makes no advisory calls (`test/sovereign.test.ts`).
