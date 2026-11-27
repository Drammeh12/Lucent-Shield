/**
 * Server agents: a small program the customer runs on their own server. Every
 * few minutes it reads the Docker Engine (version, settings, containers,
 * images) and sends a report. The checks run here, on the server, so they
 * improve without anyone updating the agent.
 *
 * The agent reports configuration only. It never sends environment variables,
 * file contents or logs, and the report is cut down to the fields below before
 * anything is stored, whatever an agent sends.
 */
import { createHash, randomBytes } from "node:crypto";
import { db } from "./db.ts";
import type { Finding, ScanResult } from "../types.ts";
import { cleanKube, evaluateKube, type KubeReport } from "./kube.ts";

export const AGENT_VERSION = "1.0.0";

/* ---------------- tokens ---------------- */

const hash = (t: string) => createHash("sha256").update(t).digest("hex");
/** A new token for this server; any earlier one stops working. Shown once, stored only as a hash. */
export function issueToken(assetId: string, orgId: string): string {
  const token = `lsa_${randomBytes(32).toString("base64url")}`;
  db.prepare("DELETE FROM agent_tokens WHERE asset_id = ?").run(assetId);
  db.prepare("INSERT INTO agent_tokens (token_hash, asset_id, org_id, created_at) VALUES (?, ?, ?, ?)").run(hash(token), assetId, orgId, new Date().toISOString());
  return token;
}
export function tokenOwner(token: string): { assetId: string; orgId: string } | null {
  if (!/^lsa_[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const r = db.prepare("SELECT asset_id, org_id FROM agent_tokens WHERE token_hash = ?").get(hash(token)) as { asset_id: string; org_id: string } | undefined;
  if (!r) return null;
  db.prepare("UPDATE agent_tokens SET last_used_at = ? WHERE token_hash = ?").run(new Date().toISOString(), hash(token));
  return { assetId: r.asset_id, orgId: r.org_id };
}

/* ---------------- the report, cleaned ---------------- */

export interface Port { hostIp: string; hostPort: number; containerPort: number; proto: string }
export interface Mount { source: string; destination: string; rw: boolean; type: string }
export interface Container {
  id: string; name: string; image: string; state: string; self: boolean;
  privileged: boolean; user: string; networkMode: string; pidMode: string;
  capAdd: string[]; securityOpt: string[]; mounts: Mount[]; ports: Port[];
  restartCount: number; imageCreated: string | null;
}
export interface Report {
  agentVersion: string;
  platform: "docker" | "kubernetes";
  kubernetes: KubeReport | null;
  host: { hostname: string; os: string; kernel: string; docker: string; apiVersion: string; rootless: boolean; securityOptions: string[]; containersRunning: number };
  containers: Container[];
  images: number;
}

const str = (v: unknown, max = 200) => String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, max);
const strs = (v: unknown, n = 20, max = 100) => (Array.isArray(v) ? v.slice(0, n).map((x) => str(x, max)) : []);
const num = (v: unknown) => (Number.isFinite(Number(v)) ? Math.max(0, Math.min(1e9, Math.floor(Number(v)))) : 0);

/** Keeps only known fields, clipped, whatever was sent. */
export function clean(input: any): Report {
  const h = input?.host ?? {};
  const kube = input?.platform === "kubernetes";
  return {
    agentVersion: str(input?.agentVersion, 20),
    platform: kube ? "kubernetes" : "docker",
    kubernetes: kube ? cleanKube(input?.kubernetes) : null,
    host: { hostname: str(h.hostname, 100), os: str(h.os, 120), kernel: str(h.kernel, 80), docker: str(h.docker, 40), apiVersion: str(h.apiVersion, 10), rootless: !!h.rootless, securityOptions: strs(h.securityOptions, 10, 120), containersRunning: num(h.containersRunning) },
    containers: (Array.isArray(input?.containers) ? input.containers.slice(0, 500) : []).map((c: any): Container => ({
      id: str(c?.id, 64).replace(/[^0-9a-f]/gi, ""), name: str(c?.name, 120), image: str(c?.image, 200), state: str(c?.state, 20), self: !!c?.self,
      privileged: !!c?.privileged, user: str(c?.user, 60), networkMode: str(c?.networkMode, 60), pidMode: str(c?.pidMode, 30),
      capAdd: strs(c?.capAdd, 40, 40).map((x) => x.toUpperCase().replace(/^CAP_/, "")), securityOpt: strs(c?.securityOpt, 10, 100),
      mounts: (Array.isArray(c?.mounts) ? c.mounts.slice(0, 50) : []).map((m: any) => ({ source: str(m?.source, 300), destination: str(m?.destination, 300), rw: !!m?.rw, type: str(m?.type, 20) })),
      ports: (Array.isArray(c?.ports) ? c.ports.slice(0, 100) : []).map((p: any) => ({ hostIp: str(p?.hostIp, 45), hostPort: num(p?.hostPort), containerPort: num(p?.containerPort), proto: str(p?.proto, 5) })),
      restartCount: num(c?.restartCount), imageCreated: c?.imageCreated && !isNaN(Date.parse(c.imageCreated)) ? new Date(c.imageCreated).toISOString() : null,
    })),
    images: num(input?.images),
  };
}

/* ---------------- the checks ---------------- */

const DB_PORTS: Record<number, string> = { 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 5984: "CouchDB", 2375: "Docker API", 2376: "Docker API" };
const DANGEROUS_CAPS = ["ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "NET_ADMIN", "DAC_READ_SEARCH", "SYS_BOOT"];
const SENSITIVE_PATHS = ["/", "/etc", "/root", "/boot", "/proc", "/sys", "/var/lib/docker", "/var/run", "/run", "/home", "/usr", "/bin", "/sbin", "/lib"];
const isSocket = (p: string) => /(^|\/)docker\.sock$|containerd\.sock$|podman\.sock$/.test(p);
const DAY = 86_400_000;

export function evaluate(r: Report, now = Date.now()): Finding[] {
  const out: Finding[] = [];
  const add = (f: Omit<Finding, "category">) => out.push({ category: "container", ...f });
  const host = r.host.hostname || "this server";

  if (!r.host.securityOptions.some((o) => /seccomp/i.test(o))) add({ rule: "container.daemon-no-seccomp", severity: "medium", location: host, title: "Docker is running without its default system-call filter", detail: "The Docker daemon reports no seccomp profile, so containers can make every Linux system call, including ones used to break out of a container.", remediation: "Run Docker with seccomp enabled (the default): remove any --seccomp-profile=unconfined from the daemon settings, and use a kernel built with seccomp." });

  for (const c of r.containers) {
    const where = `${host}/${c.name || c.id.slice(0, 12)}`;
    const ev = `${c.image}${c.state && c.state !== "running" ? ` (${c.state})` : ""}`;
    if (c.self) {
      if (c.mounts.some((m) => isSocket(m.source))) add({ rule: "container.agent-socket", severity: "info", location: where, evidence: ev, title: "The Lucent Shield agent can use the Docker API", detail: "The agent reads containers and images through the Docker socket. Access to that socket is equivalent to administrator rights on this server, even when mounted read-only; the agent only reads, but its access is not limited by Docker.", remediation: "To limit it, run a read-only Docker socket proxy that allows only listing containers, images, version and info, and point the agent at it with DOCKER_HOST." });
      continue;
    }
    if (c.privileged) add({ rule: "container.privileged", severity: "critical", location: where, evidence: ev, title: `${c.name} runs as a privileged container`, detail: "A privileged container has every capability and access to all devices. Anyone who gets into it controls the whole server.", remediation: "Remove --privileged (privileged: true). Grant only the specific capability or device the container needs." });
    if (c.mounts.some((m) => isSocket(m.source))) add({ rule: "container.docker-socket", severity: "critical", location: where, evidence: c.mounts.filter((m) => isSocket(m.source)).map((m) => m.source).join(", "), title: `${c.name} can control Docker on this server`, detail: "The Docker socket is mounted into it. Whoever reaches this container can start a privileged container and take over the server, even if the socket is mounted read-only.", remediation: "Remove the socket mount. If the container must read Docker, give it a socket proxy that allows only the read calls it needs." });
    if (c.pidMode === "host") add({ rule: "container.host-pid", severity: "high", location: where, evidence: ev, title: `${c.name} can see every process on the server`, detail: "It shares the server's process list, so it can inspect and signal processes outside the container.", remediation: "Remove --pid=host unless it is a monitoring tool that truly needs it." });
    if (c.networkMode === "host") add({ rule: "container.host-network", severity: "medium", location: where, evidence: ev, title: `${c.name} uses the server's network directly`, detail: "With host networking, every port it opens is open on the server, and it can reach services bound to localhost.", remediation: "Use a bridge network and publish only the ports that are needed." });
    const caps = c.capAdd.filter((x) => DANGEROUS_CAPS.includes(x));
    if (caps.length) add({ rule: "container.dangerous-capabilities", severity: "high", location: where, evidence: caps.join(", "), title: `${c.name} has powerful Linux capabilities`, detail: `It was given ${caps.join(", ")}, which can be used to escape the container or change the server.`, remediation: "Remove these from --cap-add. Most applications need none of them." });
    const unconfined = c.securityOpt.filter((o) => /(seccomp|apparmor)[=:]unconfined|label[=:]disable/i.test(o));
    if (unconfined.length) add({ rule: "container.unconfined", severity: "high", location: where, evidence: unconfined.join(", "), title: `${c.name} runs without its security profile`, detail: "Its seccomp or AppArmor (or SELinux) protection was switched off.", remediation: "Remove the unconfined security options." });
    const writable = c.mounts.filter((m) => m.rw && m.type !== "volume" && SENSITIVE_PATHS.includes(m.source.replace(/\/+$/, "") || "/"));
    if (writable.length) add({ rule: "container.sensitive-mount", severity: "high", location: where, evidence: writable.map((m) => `${m.source} → ${m.destination}`).join(", "), title: `${c.name} can write to the server's system folders`, detail: "A system folder of the server is mounted with write access, so the container can change the server itself.", remediation: "Mount only the folders the application needs, read-only where possible." });
    if (!c.user || c.user === "0" || c.user === "root" || c.user.startsWith("0:") || c.user.startsWith("root:")) {
      if (!r.host.rootless) add({ rule: "container.runs-as-root", severity: "low", location: where, evidence: ev, title: `${c.name} runs as root`, detail: "Its processes run as root inside the container. A flaw in the application gives an attacker root there, one step closer to the server.", remediation: "Add a USER line to the Dockerfile (or --user) so it runs as an unprivileged user." });
    }
    for (const p of c.ports) {
      const open = !p.hostIp || p.hostIp === "0.0.0.0" || p.hostIp === "::";
      const name = DB_PORTS[p.containerPort] ?? DB_PORTS[p.hostPort];
      if (open && name) add({ rule: p.containerPort === 2375 || p.containerPort === 2376 ? "container.docker-api-exposed" : "container.database-exposed", severity: p.containerPort === 2375 ? "critical" : "high", location: where, evidence: `${p.hostIp || "0.0.0.0"}:${p.hostPort} → ${p.containerPort}/${p.proto || "tcp"}`, title: `${name} in ${c.name} is published on every network interface`, detail: "The port is open on all of the server's addresses. If the server's firewall allows it, anyone on the internet can try to connect.", remediation: `Publish it on 127.0.0.1 only (-p 127.0.0.1:${p.hostPort}:${p.containerPort}), or not at all if only other containers use it.` });
    }
    if (c.state === "running" && c.imageCreated && now - Date.parse(c.imageCreated) > 365 * DAY) add({ rule: "container.old-image", severity: "low", location: where, evidence: `${c.image}, built ${c.imageCreated.slice(0, 10)}`, title: `${c.name} runs an image more than a year old`, detail: "Images that are not rebuilt keep the operating-system packages they were built with, including any fixed since.", remediation: "Rebuild the image on a current base image and redeploy it, and rebuild regularly." });
    if (c.restartCount >= 10) add({ rule: "container.restart-loop", severity: "low", location: where, evidence: `${c.restartCount} restarts`, title: `${c.name} keeps restarting`, detail: "Docker has restarted it many times, which usually means it crashes on start.", remediation: `Check its logs (docker logs ${c.name}) and fix the cause.` });
  }
  return out;
}

export function toResult(target: string, r: Report, version: string): ScanResult {
  const now = new Date().toISOString();
  if (r.platform === "kubernetes" && r.kubernetes) {
    const k = r.kubernetes, name = r.host.hostname || "cluster";
    const findings = evaluateKube(name, k);
    findings.push({ rule: "scan.coverage", severity: "info", category: "container", location: name, title: "What was checked", detail: `Kubernetes ${k.version || "(version unknown)"}: ${k.pods.length} pods in ${k.namespaces.length} namespaces, ${k.services.length} services and ${k.bindings.length} cluster role bindings, reported by agent ${r.agentVersion || "(unknown version)"}. Pods in kube-system and the agent's own namespace are not checked: system components often need these rights.`, remediation: "Nothing to do." });
    return { tool: "Lucent Shield", version, target, mode: "host", startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(), filesScanned: 0, findings };
  }
  const findings = evaluate(r);
  findings.push({ rule: "scan.coverage", severity: "info", category: "container", location: r.host.hostname, title: "What was checked", detail: `Docker ${r.host.docker || "(version unknown)"} on ${r.host.os || "an unknown system"}: ${r.containers.length} containers (${r.containers.filter((c) => c.state === "running").length} running) and ${r.images} images, reported by agent ${r.agentVersion || "(unknown version)"}.`, remediation: "Nothing to do." });
  return { tool: "Lucent Shield", version, target, mode: "host", startedAt: now, finishedAt: now, filesScanned: 0, findings };
}
