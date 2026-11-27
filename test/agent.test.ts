// Server agents: the real agent program reads a stand-in Docker Engine over a
// unix socket and reports; the server checks the containers, keeps no secrets
// the agent might have seen, refuses wrong tokens, and notices a silent agent.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, execFile, type ChildProcess } from "node:child_process";
import { createServer, type Server } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { DatabaseSync } from "node:sqlite";
import { evaluate, clean } from "../src/server/agents.ts";

const ROOT = join(import.meta.dirname, "..");
const run = promisify(execFile);

test("container checks: each risky setting is found, a careful container is not", () => {
  const r = clean({
    host: { hostname: "web-1", securityOptions: ["name=seccomp,profile=builtin"], docker: "27.1.1" },
    containers: [
      { id: "a1", name: "legacy", image: "acme/legacy:1", state: "running", privileged: true, user: "", mounts: [{ source: "/var/run/docker.sock", destination: "/var/run/docker.sock", rw: false }], ports: [{ hostIp: "0.0.0.0", hostPort: 3306, containerPort: 3306, proto: "tcp" }], capAdd: ["cap_sys_admin"], securityOpt: ["seccomp=unconfined"], pidMode: "host", networkMode: "host", imageCreated: "2023-01-01T00:00:00Z", restartCount: 25 },
      { id: "b2", name: "careful", image: "acme/api:2", state: "running", user: "1000:1000", mounts: [{ source: "/srv/data", destination: "/data", rw: true }], ports: [{ hostIp: "127.0.0.1", hostPort: 5432, containerPort: 5432 }], imageCreated: new Date().toISOString() },
      { id: "c3", name: "agent", image: "node:22-alpine", state: "running", self: true, user: "", mounts: [{ source: "/var/run/docker.sock", destination: "/var/run/docker.sock" }] },
      { id: "d4", name: "etc-writer", image: "x", state: "running", user: "app", mounts: [{ source: "/etc", destination: "/host-etc", rw: true }] },
    ],
  });
  const f = evaluate(r);
  const of = (name: string) => f.filter((x) => x.location?.endsWith("/" + name)).map((x) => x.rule).sort();
  assert.deepEqual(of("legacy"), ["container.dangerous-capabilities", "container.database-exposed", "container.docker-socket", "container.host-network", "container.host-pid", "container.old-image", "container.privileged", "container.restart-loop", "container.runs-as-root", "container.unconfined"]);
  assert.deepEqual(of("careful"), [], "local-only port, unprivileged user, ordinary folder");
  assert.deepEqual(of("agent"), ["container.agent-socket"], "the agent's own access is explained, not alarmed");
  assert.deepEqual(of("etc-writer"), ["container.sensitive-mount"]);
  assert.ok(!f.some((x) => x.rule === "container.daemon-no-seccomp"));
  assert.ok(evaluate(clean({ host: { securityOptions: [] }, containers: [] })).some((x) => x.rule === "container.daemon-no-seccomp"));
});

/* ---------------- a stand-in Docker Engine on a unix socket ---------------- */

const SECRET_ENV = "DB_PASSWORD=hunter2-very-secret";
const CONTAINERS = [
  { Id: "aaaa1111".padEnd(64, "0"), Name: "/shop-db", Image: "sha256:img1", Config: { Image: "mysql:5.7", User: "", Env: [SECRET_ENV], Hostname: "aaaa1111" }, State: { Status: "running" }, RestartCount: 0,
    HostConfig: { Privileged: true, NetworkMode: "bridge", PidMode: "", CapAdd: null, SecurityOpt: null }, Mounts: [{ Type: "bind", Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock", RW: false }],
    NetworkSettings: { Ports: { "3306/tcp": [{ HostIp: "0.0.0.0", HostPort: "3306" }] } } },
  { Id: "bbbb2222".padEnd(64, "0"), Name: "/api", Image: "sha256:img2", Config: { Image: "acme/api:3", User: "node", Env: ["NODE_ENV=production"] }, State: { Status: "running" }, RestartCount: 0,
    HostConfig: { Privileged: false, NetworkMode: "bridge" }, Mounts: [], NetworkSettings: { Ports: { "8080/tcp": [{ HostIp: "127.0.0.1", HostPort: "8080" }] } } },
];
let dockerd: Server, proc: ChildProcess, base = "", dataDir = "", sock = "";
before(async () => {
  dataDir = mkdtempSync(join(tmpdir(), "ls-agent-"));
  sock = join(dataDir, "docker.sock");
  dockerd = createServer((req, res) => {
    const send = (b: unknown) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    if (req.method !== "GET") { res.writeHead(405); return res.end("{}"); }
    const p = req.url ?? "";
    if (p === "/version") return send({ Version: "27.1.1", ApiVersion: "1.46" });
    if (p === "/info") return send({ Name: "lagos-web-1", OperatingSystem: "Ubuntu 24.04 LTS", KernelVersion: "6.8.0", SecurityOptions: ["name=apparmor", "name=seccomp,profile=builtin"], ContainersRunning: 2 });
    if (p.startsWith("/containers/json")) return send(CONTAINERS.map((c) => ({ Id: c.Id, Image: c.Config.Image, State: c.State.Status })));
    if (p === "/images/json") return send([{ Id: "sha256:img1", Created: Math.floor(Date.parse("2022-06-01") / 1000) }, { Id: "sha256:img2", Created: Math.floor(Date.now() / 1000) }]);
    const m = /^\/containers\/([0-9a-f]+)\/json$/.exec(p);
    const c = m && CONTAINERS.find((x) => x.Id === m[1]);
    if (c) return send(c);
    res.writeHead(404); res.end("{}");
  });
  await new Promise<void>((r) => dockerd.listen(sock, r));
  const port = 20000 + Math.floor(Math.random() * 30000);
  base = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = { ...process.env, PORT: String(port), LUCENT_DATA_DIR: dataDir, LUCENT_TICK_MS: "400", LUCENT_REQUIRE_2FA: "0", LUCENT_AGENT_INTERVAL_SEC: "30" };
  delete env.LUCENT_LIMITS;
  proc = spawn(process.execPath, [...process.execArgv, join(ROOT, "src/server/server.ts")], { env, stdio: "ignore" });
  for (let i = 0; i < 100; i++) { try { await fetch(base + "/api/auth"); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
});
after(() => { proc?.kill(); dockerd?.close(); rmSync(dataDir, { recursive: true, force: true }); });

async function call(path: string, method = "GET", body?: unknown, cookie = "", headers: Record<string, string> = {}) {
  const r = await fetch(base + path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}), ...headers }, body: body ? JSON.stringify(body) : undefined });
  const raw = await r.text();
  let data: any = null; try { data = JSON.parse(raw); } catch { /* text */ }
  return { status: r.status, data, raw, cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}
const agent = (token: string, extra: Record<string, string> = {}) => run(process.execPath, [join(ROOT, "agent/lucent-agent.mjs")], { env: { ...process.env, LUCENT_URL: base, LUCENT_AGENT_TOKEN: token, DOCKER_HOST: `unix://${sock}`, LUCENT_AGENT_ONCE: "1", ...extra }, timeout: 30_000 });

test("agent: add a server, the real agent reports, containers are checked, tokens are guarded", async () => {
  const me = (await call("/api/signup", "POST", { name: "Bola", email: "bola@example.com", password: "Bola-Long-Password-1" })).cookie;
  assert.equal((await call("/api/v1/agents", "POST", { name: "web-1" }, me)).status, 400, "permission must be confirmed");
  const made = await call("/api/v1/agents", "POST", { name: "Lagos web 1", authorized: true }, me);
  assert.equal(made.status, 200);
  const { asset, token, run: how } = made.data;
  assert.match(token, /^lsa_[A-Za-z0-9_-]{43}$/);
  assert.match(how.docker, /docker\.sock:ro/);
  assert.match(how.docker, new RegExp(token));
  assert.ok(!(await call("/api/assets", "GET", undefined, me)).raw.includes(token), "the token is shown once, never listed");
  assert.equal((await call(`/api/assets/${asset.id}/scan`, "POST", { authorized: true }, me)).status, 400, "servers report through their agent");

  // The agent program is served, and it refuses to send its token over plain HTTP to another host.
  const prog = await fetch(base + "/agent/lucent-agent.mjs");
  assert.equal(prog.status, 200);
  assert.match(await prog.text(), /never environment variables/);
  await assert.rejects(agent(token, { LUCENT_URL: "http://shield.example.com" }));
  await assert.rejects(agent("lsa_" + "x".repeat(43)), "a wrong token is refused");

  // A real report.
  const out = await agent(token);
  assert.match(out.stdout, /reported 2 containers and 2 images/);
  const a = (await call(`/api/assets/${asset.id}`, "GET", undefined, me)).data.asset;
  assert.equal(a.host.hostname, "lagos-web-1");
  assert.equal(a.host.docker, "27.1.1");
  assert.equal(a.host.containers.length, 2);
  const rules = a.findings.map((f: any) => `${f.rule}@${f.location}`);
  assert.ok(rules.includes("container.privileged@lagos-web-1/shop-db"));
  assert.ok(rules.includes("container.docker-socket@lagos-web-1/shop-db"));
  assert.ok(rules.includes("container.database-exposed@lagos-web-1/shop-db"));
  assert.ok(rules.includes("container.old-image@lagos-web-1/shop-db"));
  assert.ok(!rules.some((r: string) => r.endsWith("/api")), "the careful container is clean");
  assert.equal(a.shield, "exposed");
  assert.ok((await call("/api/v1/findings", "GET", undefined, me)).data.findings.some((f: any) => f.rule === "container.privileged"));
  assert.match((await call(`/api/assets/${asset.id}/report?format=md`, "GET", undefined, me)).raw, /Server and containers \(agent\)/);

  // Nothing the agent might have seen in a container's settings is kept.
  const db = new DatabaseSync(join(dataDir, "lucent.db"));
  const dump = (db.prepare("SELECT doc FROM assets").all() as { doc: string }[]).map((r) => r.doc).join("\n") + JSON.stringify(db.prepare("SELECT doc FROM findings").all());
  assert.ok(!dump.includes("hunter2") && !dump.includes("DB_PASSWORD"));
  assert.ok(!JSON.stringify(db.prepare("SELECT * FROM agent_tokens").all()).includes(token), "only a hash of the token is stored");

  // Junk in a report is ignored; the fields are clipped.
  const junk = await call("/api/v1/agent/report", "POST", { host: { hostname: "x".repeat(5000), evil: "<script>" }, containers: [{ name: "n", env: [SECRET_ENV], privileged: "yes" }], images: -5 }, "", { authorization: `Bearer ${token}` });
  assert.equal(junk.status, 200);
  const j = (await call(`/api/assets/${asset.id}`, "GET", undefined, me)).data.asset;
  assert.equal(j.host.hostname.length, 100);
  assert.ok(!JSON.stringify(j).includes("<script>") && !JSON.stringify(j).includes("hunter2"));

  // A silent agent is noticed once.
  db.prepare("UPDATE assets SET doc = json_set(doc, '$.host.lastReportAt', ?) WHERE id = ?").run(new Date(Date.now() - 3600_000).toISOString(), asset.id);
  let alerts: any[] = [];
  for (let i = 0; i < 40 && !alerts.length; i++) { await new Promise((r) => setTimeout(r, 250)); alerts = (await call("/api/alerts", "GET", undefined, me)).data.alerts.filter((x: any) => /has not reported/.test(x.message)); }
  assert.equal(alerts.length, 1);
  await new Promise((r) => setTimeout(r, 1200));
  assert.equal((await call("/api/alerts", "GET", undefined, me)).data.alerts.filter((x: any) => /has not reported/.test(x.message)).length, 1, "said once");
  await agent(token);
  const back = (await call("/api/v1/ledger?action=agent.reporting-again", "GET", undefined, me)).data.entries;
  assert.equal(back.length, 1);

  // Replacing the token stops the old one; another organisation cannot replace it.
  const other = (await call("/api/signup", "POST", { name: "Eze", email: "eze@example.com", password: "Eze-Long-Password-1" })).cookie;
  assert.equal((await call(`/api/v1/agents/${asset.id}/token`, "POST", {}, other)).status, 404);
  const fresh = (await call(`/api/v1/agents/${asset.id}/token`, "POST", {}, me)).data.token;
  await assert.rejects(agent(token));
  await agent(fresh);
  // Removing the server stops its agent.
  await call(`/api/assets/${asset.id}`, "DELETE", undefined, me);
  await assert.rejects(agent(fresh));
  db.close();
});

test("kubernetes: the real agent reads a cluster through kubectl proxy; the checks find what matters", async () => {
  const pod = (ns: string, name: string, spec: any, owner?: string) => ({ metadata: { namespace: ns, name, ownerReferences: owner ? [{ kind: "ReplicaSet", name: owner }] : undefined }, spec });
  const pods = [
    pod("shop", "api-7d9f8c6b5d-abcde", { containers: [{ name: "api", image: "acme/api:latest", env: [{ name: "DB_PASSWORD", value: "hunter2-cluster-secret" }], securityContext: { privileged: true } }], volumes: [{ name: "sock", hostPath: { path: "/var/run/docker.sock" } }] }, "api-7d9f8c6b5d"),
    pod("shop", "api-7d9f8c6b5d-fghij", { containers: [{ name: "api", image: "acme/api:latest", securityContext: { privileged: true } }], volumes: [{ name: "sock", hostPath: { path: "/var/run/docker.sock" } }] }, "api-7d9f8c6b5d"),
    pod("shop", "web-1", { hostNetwork: true, securityContext: { runAsNonRoot: true, runAsUser: 1000 }, containers: [{ name: "web", image: "acme/web@sha256:abc", securityContext: { allowPrivilegeEscalation: false, capabilities: { add: ["NET_ADMIN"] } } }] }),
    pod("billing", "worker", { securityContext: { runAsNonRoot: true, runAsUser: 1000 }, containers: [{ name: "w", image: "acme/worker:1.4.2" }] }),
    pod("kube-system", "kube-proxy-x", { hostNetwork: true, containers: [{ name: "kube-proxy", image: "k8s/kube-proxy:v1.30", securityContext: { privileged: true } }] }),
  ];
  const k8s = createServer((req, res) => {
    const u = new URL(req.url ?? "/", "http://x");
    const send = (b: unknown) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    if (req.method !== "GET") { res.writeHead(405); return res.end("{}"); }
    if (u.pathname === "/version") return send({ gitVersion: "v1.30.2" });
    // Pods come in two pages, like the real API with ?limit and continue.
    if (u.pathname === "/api/v1/pods") return u.searchParams.get("continue") ? send({ items: pods.slice(3), metadata: {} }) : send({ items: pods.slice(0, 3), metadata: { continue: "page2" } });
    if (u.pathname === "/api/v1/services") return send({ items: [{ metadata: { namespace: "billing", name: "db" }, spec: { type: "LoadBalancer", ports: [{ port: 5432, targetPort: 5432, nodePort: 31432 }] } }, { metadata: { namespace: "shop", name: "web" }, spec: { type: "LoadBalancer", ports: [{ port: 443 }] } }] });
    if (u.pathname === "/api/v1/namespaces") return send({ items: ["default", "shop", "billing", "kube-system"].map((name) => ({ metadata: { name } })) });
    if (u.pathname === "/apis/networking.k8s.io/v1/networkpolicies") return send({ items: [{ metadata: { namespace: "billing", name: "default-deny" } }] });
    if (u.pathname === "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings") return send({ items: [
      { metadata: { name: "ci-admin" }, roleRef: { name: "cluster-admin" }, subjects: [{ kind: "ServiceAccount", name: "deployer", namespace: "ci" }] },
      { metadata: { name: "oops" }, roleRef: { name: "cluster-admin" }, subjects: [{ kind: "Group", name: "system:anonymous" }] },
      { metadata: { name: "kube-system-ok" }, roleRef: { name: "cluster-admin" }, subjects: [{ kind: "ServiceAccount", name: "x", namespace: "kube-system" }] } ] });
    res.writeHead(404); res.end("{}");
  });
  await new Promise<void>((r) => k8s.listen(0, "127.0.0.1", r));
  try {
    const me = (await call("/api/signup", "POST", { name: "Kemi", email: "kemi@example.com", password: "Kemi-Long-Password-1" })).cookie;
    const made = (await call("/api/v1/agents", "POST", { name: "Lagos cluster", platform: "kubernetes", authorized: true }, me)).data;
    assert.equal(made.platform, "kubernetes");
    assert.match(made.run.kubernetes, /kubectl apply -f http:\/\/127\.0\.0\.1:\d+\/agent\/kubernetes\.yaml/);
    assert.match(made.run.kubernetes, new RegExp(`--from-literal=token=${made.token}`));
    const yaml = await (await fetch(base + "/agent/kubernetes.yaml")).text();
    assert.match(yaml, /value: "http:\/\/127\.0\.0\.1:\d+"/);
    assert.match(yaml, /readOnlyRootFilesystem: true/);
    assert.match(yaml, /\n    \/\/ Lucent Shield agent:/, "the program is indented inside the config map");
    assert.ok(!/resources: \["secrets"|configmaps/.test(yaml.split("kind: ConfigMap")[0]), "the role never reads secrets or config maps");

    const out = await agent(made.token, { KUBERNETES_API_URL: `http://127.0.0.1:${(k8s.address() as any).port}`, LUCENT_CLUSTER_NAME: "lagos-prod" });
    assert.match(out.stdout, /reported 5 pods in 4 namespaces/);
    const a = (await call(`/api/assets/${made.asset.id}`, "GET", undefined, me)).data.asset;
    assert.equal(a.host.platform, "kubernetes");
    assert.equal(a.host.docker, "v1.30.2");
    const r = a.findings.map((f: any) => `${f.rule}@${f.location}`);
    const has = (x: string, loc = "") => r.some((y: string) => y.startsWith(x + "@") && y.includes(loc));
    assert.ok(has("k8s.privileged", "lagos-prod/shop/Deployment/api/api"));
    assert.equal(r.filter((x: string) => x.startsWith("k8s.privileged@")).length, 1, "two replicas, one finding; kube-system is not checked");
    assert.ok(has("k8s.runtime-socket", "shop/Deployment/api"));
    assert.ok(has("k8s.unpinned-image", "Deployment/api"));
    assert.ok(has("k8s.runs-as-root", "Deployment/api"));
    assert.ok(has("k8s.host-network", "shop/web-1"));
    assert.ok(has("k8s.dangerous-capabilities", "web-1/web"));
    assert.ok(!has("k8s.runs-as-root", "web-1") && !has("k8s.unpinned-image", "web-1"), "non-root and pinned by digest");
    assert.ok(!has("k8s.runs-as-root", "billing"));
    assert.ok(has("k8s.database-exposed", "billing/service/db"));
    assert.ok(!has("k8s.database-exposed", "shop/service/web"));
    assert.ok(has("k8s.cluster-admin-everyone", "clusterrolebinding/oops"));
    assert.ok(has("k8s.service-account-cluster-admin", "clusterrolebinding/ci-admin"));
    assert.ok(!has("k8s.service-account-cluster-admin", "kube-system-ok"));
    assert.ok(has("k8s.no-network-policy", "lagos-prod/shop"));
    assert.ok(!has("k8s.no-network-policy", "billing"));
    assert.ok(!r.some((x: string) => x.includes("kube-system/")));
    const db = new DatabaseSync(join(dataDir, "lucent.db"));
    const dump = JSON.stringify(db.prepare("SELECT doc FROM assets").all()) + JSON.stringify(db.prepare("SELECT doc FROM findings").all());
    assert.ok(!dump.includes("hunter2-cluster-secret") && !dump.includes("DB_PASSWORD"), "environment variables never leave the cluster");
    db.close();
  } finally { k8s.close(); }
});
