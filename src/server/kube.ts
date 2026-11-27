/**
 * Kubernetes clusters, reported by the same agent running inside the cluster
 * with a read-only role. The report carries workload settings only (never
 * environment variables, secrets or config maps), is cut down to the fields
 * below whatever is sent, and is checked here.
 */
import type { Finding } from "../types.ts";

export interface KubeContainer { name: string; image: string; privileged: boolean; runAsUser: number | null; runAsNonRoot: boolean | null; allowPrivilegeEscalation: boolean | null; capAdd: string[] }
export interface KubePod { namespace: string; name: string; owner: string; hostNetwork: boolean; hostPID: boolean; hostIPC: boolean; runAsUser: number | null; runAsNonRoot: boolean | null; hostPaths: string[]; containers: KubeContainer[] }
export interface KubeReport {
  version: string;
  pods: KubePod[];
  services: { namespace: string; name: string; type: string; ports: { port: number; nodePort: number; targetPort: number }[] }[];
  namespaces: string[];
  networkPolicyNamespaces: string[];
  bindings: { name: string; role: string; subjects: { kind: string; name: string; namespace: string }[] }[];
}

const str = (v: unknown, max = 200) => String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, max);
const num = (v: unknown) => (v === null || v === undefined || v === "" || !Number.isFinite(Number(v)) ? null : Math.max(0, Math.min(1e9, Math.floor(Number(v)))));
const bool = (v: unknown) => (v === true ? true : v === false ? false : null);
const arr = (v: unknown, n: number) => (Array.isArray(v) ? v.slice(0, n) : []);

export function cleanKube(k: any): KubeReport {
  return {
    version: str(k?.version, 40),
    pods: arr(k?.pods, 3000).map((p: any) => ({
      namespace: str(p?.namespace, 63), name: str(p?.name, 253), owner: str(p?.owner, 300), hostNetwork: p?.hostNetwork === true, hostPID: p?.hostPID === true, hostIPC: p?.hostIPC === true,
      runAsUser: num(p?.runAsUser), runAsNonRoot: bool(p?.runAsNonRoot), hostPaths: arr(p?.hostPaths, 30).map((x: unknown) => str(x, 300)),
      containers: arr(p?.containers, 30).map((c: any) => ({ name: str(c?.name, 63), image: str(c?.image, 300), privileged: c?.privileged === true, runAsUser: num(c?.runAsUser), runAsNonRoot: bool(c?.runAsNonRoot), allowPrivilegeEscalation: bool(c?.allowPrivilegeEscalation), capAdd: arr(c?.capAdd, 40).map((x: unknown) => str(x, 40).toUpperCase().replace(/^CAP_/, "")) })),
    })),
    services: arr(k?.services, 2000).map((s: any) => ({ namespace: str(s?.namespace, 63), name: str(s?.name, 253), type: str(s?.type, 20), ports: arr(s?.ports, 50).map((x: any) => ({ port: num(x?.port) ?? 0, nodePort: num(x?.nodePort) ?? 0, targetPort: num(x?.targetPort) ?? 0 })) })),
    namespaces: arr(k?.namespaces, 1000).map((x: unknown) => str(x, 63)),
    networkPolicyNamespaces: arr(k?.networkPolicyNamespaces, 1000).map((x: unknown) => str(x, 63)),
    bindings: arr(k?.bindings, 2000).map((b: any) => ({ name: str(b?.name, 253), role: str(b?.role, 253), subjects: arr(b?.subjects, 50).map((s: any) => ({ kind: str(s?.kind, 30), name: str(s?.name, 253), namespace: str(s?.namespace, 63) })) })),
  };
}

const SYSTEM = (ns: string) => ns === "kube-system" || ns === "kube-public" || ns === "kube-node-lease" || ns === "lucent-shield";
const DANGEROUS_CAPS = ["ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "NET_ADMIN", "DAC_READ_SEARCH", "SYS_BOOT"];
const SENSITIVE_PATHS = ["/", "/etc", "/root", "/boot", "/proc", "/sys", "/var/lib/docker", "/var/lib/kubelet", "/var/run", "/run", "/home", "/usr", "/bin", "/sbin", "/lib", "/var/log"];
const isSocket = (p: string) => /(^|\/)(docker|containerd|crio|podman)\.sock$/.test(p);
const DB_PORTS: Record<number, string> = { 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 5984: "CouchDB", 2375: "Docker API", 9000: "an admin panel", 8500: "Consul", 2379: "etcd" };

export function evaluateKube(cluster: string, k: KubeReport): Finding[] {
  const out: Finding[] = [];
  const seen = new Set<string>();
  const add = (f: Omit<Finding, "category">) => { const key = `${f.rule}|${f.location}`; if (seen.has(key)) return; seen.add(key); out.push({ category: "container", ...f }); };

  for (const p of k.pods) {
    if (SYSTEM(p.namespace)) continue;
    const where = `${cluster}/${p.namespace}/${p.owner || p.name}`;
    if (p.hostPID) add({ rule: "k8s.host-pid", severity: "high", location: where, title: `${p.owner || p.name} can see every process on its node`, detail: "hostPID shares the node's process list with the pod.", remediation: "Remove hostPID: true unless it is a node-monitoring tool that truly needs it." });
    if (p.hostIPC) add({ rule: "k8s.host-ipc", severity: "high", location: where, title: `${p.owner || p.name} shares the node's memory channels`, detail: "hostIPC lets the pod talk to processes on the node outside Kubernetes.", remediation: "Remove hostIPC: true." });
    if (p.hostNetwork) add({ rule: "k8s.host-network", severity: "medium", location: where, title: `${p.owner || p.name} uses its node's network directly`, detail: "With hostNetwork, it can reach services bound to the node's localhost and bypass network policies.", remediation: "Remove hostNetwork: true and expose it through a Service." });
    const sockets = p.hostPaths.filter(isSocket);
    if (sockets.length) add({ rule: "k8s.runtime-socket", severity: "critical", location: where, evidence: sockets.join(", "), title: `${p.owner || p.name} can control the container runtime on its node`, detail: "The container runtime's socket is mounted, so whoever reaches this pod can start privileged containers and take over the node.", remediation: "Remove the hostPath mount of the runtime socket." });
    const sensitive = p.hostPaths.filter((x) => SENSITIVE_PATHS.includes(x.replace(/\/+$/, "") || "/"));
    if (sensitive.length) add({ rule: "k8s.sensitive-host-path", severity: "high", location: where, evidence: sensitive.join(", "), title: `${p.owner || p.name} mounts system folders of its node`, detail: "A system folder of the node is mounted into the pod, so it can read or change the node itself.", remediation: "Use volumes instead of hostPath, or mount only what is needed, read-only." });
    for (const c of p.containers) {
      const w = `${where}/${c.name}`;
      if (c.privileged) add({ rule: "k8s.privileged", severity: "critical", location: w, evidence: c.image, title: `${c.name} in ${p.owner || p.name} runs privileged`, detail: "A privileged container has every capability and access to the node's devices. Anyone who gets into it controls the node.", remediation: "Set securityContext.privileged to false and grant only the capability it needs." });
      const caps = c.capAdd.filter((x) => DANGEROUS_CAPS.includes(x));
      if (caps.length) add({ rule: "k8s.dangerous-capabilities", severity: "high", location: w, evidence: caps.join(", "), title: `${c.name} in ${p.owner || p.name} has powerful Linux capabilities`, detail: `It adds ${caps.join(", ")}, which can be used to escape the container.`, remediation: "Remove them from securityContext.capabilities.add, and drop ALL by default." });
      const nonRoot = c.runAsNonRoot ?? p.runAsNonRoot, user = c.runAsUser ?? p.runAsUser;
      if (nonRoot !== true && (user === null || user === 0)) add({ rule: "k8s.runs-as-root", severity: "low", location: w, evidence: c.image, title: `${c.name} in ${p.owner || p.name} may run as root`, detail: "Nothing stops it running as root, so a flaw in the application gives an attacker root inside the container.", remediation: "Set securityContext.runAsNonRoot: true and a non-zero runAsUser, and allowPrivilegeEscalation: false." });
      const tag = c.image.includes("@") ? "digest" : c.image.split("/").pop()!.split(":")[1] ?? "";
      if (!tag || tag === "latest") add({ rule: "k8s.unpinned-image", severity: "low", location: w, evidence: c.image, title: `${c.name} in ${p.owner || p.name} runs an unpinned image`, detail: "Without a fixed tag or digest, a different image can be pulled the next time the pod starts, without anyone reviewing it.", remediation: "Use a specific version tag, or better, the image digest (@sha256:…)." });
    }
  }

  for (const s of k.services) {
    if (s.type !== "LoadBalancer" && s.type !== "NodePort") continue;
    for (const port of s.ports) {
      const name = DB_PORTS[port.port] ?? DB_PORTS[port.targetPort];
      if (name) add({ rule: "k8s.database-exposed", severity: "high", location: `${cluster}/${s.namespace}/service/${s.name}`, evidence: `${s.type} port ${port.port}${port.nodePort ? ` (node port ${port.nodePort})` : ""}`, title: `${name} is exposed outside the cluster by ${s.name}`, detail: `A ${s.type} service makes it reachable from outside the cluster${s.type === "LoadBalancer" ? ", usually from the internet" : " on every node"}.`, remediation: "Make it a ClusterIP service, and reach it from outside only through a VPN, a bastion or kubectl port-forward." });
    }
  }

  for (const b of k.bindings) {
    if (b.role !== "cluster-admin") continue;
    for (const s of b.subjects) {
      if (s.kind === "Group" && ["system:anonymous", "system:unauthenticated", "system:authenticated"].includes(s.name)) add({ rule: "k8s.cluster-admin-everyone", severity: "critical", location: `${cluster}/clusterrolebinding/${b.name}`, evidence: `${s.kind} ${s.name}`, title: `${s.name === "system:authenticated" ? "Every signed-in identity" : "Anyone"} is cluster-admin`, detail: `Binding ${b.name} gives full control of the cluster to ${s.name}.`, remediation: `Delete the binding (kubectl delete clusterrolebinding ${b.name}) and grant narrow roles to named people.` });
      else if (s.kind === "ServiceAccount" && !SYSTEM(s.namespace)) add({ rule: "k8s.service-account-cluster-admin", severity: "high", location: `${cluster}/clusterrolebinding/${b.name}`, evidence: `${s.namespace}/${s.name}`, title: `Service account ${s.namespace}/${s.name} is cluster-admin`, detail: "Every pod running as this service account has full control of the cluster. If one is compromised, so is the cluster.", remediation: "Give it a Role with only the permissions it needs, in its own namespace." });
    }
  }

  const withPods = new Set(k.pods.map((p) => p.namespace).filter((n) => !SYSTEM(n)));
  const covered = new Set(k.networkPolicyNamespaces);
  const open = [...withPods].filter((n) => !covered.has(n)).sort();
  for (const n of open.slice(0, 20)) add({ rule: "k8s.no-network-policy", severity: "low", location: `${cluster}/${n}`, title: `Namespace ${n} has no network policy`, detail: "Every pod in it can talk to every other pod in the cluster, so one compromised pod can reach them all.", remediation: "Add a default-deny NetworkPolicy to the namespace, then allow only the traffic it needs." });
  return out;
}
