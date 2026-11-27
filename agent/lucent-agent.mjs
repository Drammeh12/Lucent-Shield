#!/usr/bin/env node
// Lucent Shield agent: reads how Docker is set up on this server and reports
// it to Lucent Shield every few minutes, so containers can be checked for
// risky settings. Node.js 18 or newer, no packages.
//
// It only reads (GET /version, /info, /containers/json, /containers/{id}/json
// and /images/json from the Docker Engine API) and it only sends the fields
// listed in collect() below: never environment variables, files, logs or the
// contents of anything.
//
// Settings (environment variables):
//   LUCENT_URL           the address of Lucent Shield, e.g. https://shield.example.com
//   LUCENT_AGENT_TOKEN   the token shown once when the server was added
//   DOCKER_HOST          optional: unix:///var/run/docker.sock (default), or
//                        tcp://host:port for a read-only Docker socket proxy
//   LUCENT_AGENT_ONCE=1  send one report and exit (for testing)
import http from "node:http";
import os from "node:os";

const VERSION = "1.0.0";
const URL_BASE = (process.env.LUCENT_URL || "").replace(/\/+$/, "");
const TOKEN = process.env.LUCENT_AGENT_TOKEN || "";
const DOCKER = process.env.DOCKER_HOST || "unix:///var/run/docker.sock";
const ONCE = process.env.LUCENT_AGENT_ONCE === "1";

if (!URL_BASE || !TOKEN) {
  console.error("lucent-agent: set LUCENT_URL and LUCENT_AGENT_TOKEN.");
  process.exit(2);
}
if (!/^https:\/\//.test(URL_BASE) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(URL_BASE)) {
  console.error("lucent-agent: LUCENT_URL must use https:// so the token is never sent in the clear.");
  process.exit(2);
}

/** GET from the Docker Engine API, over the unix socket or a TCP proxy. Read-only. */
function docker(path) {
  return new Promise((resolve, reject) => {
    const target = DOCKER.startsWith("unix://") ? { socketPath: DOCKER.slice(7) } : (() => { const u = new URL(DOCKER.replace(/^tcp:/, "http:")); return { host: u.hostname, port: Number(u.port) || 2375 }; })();
    const req = http.request({ ...target, path, method: "GET", headers: { host: "docker" }, timeout: 15000 }, (res) => {
      let data = "";
      res.setEncoding("utf8");
      res.on("data", (c) => { data += c; if (data.length > 20e6) req.destroy(new Error("Docker answer too large")); });
      res.on("end", () => {
        if (res.statusCode >= 300) return reject(new Error(`Docker answered ${res.statusCode} for ${path}`));
        try { resolve(JSON.parse(data)); } catch { reject(new Error(`Docker sent something unreadable for ${path}`)); }
      });
    });
    req.on("timeout", () => req.destroy(new Error("Docker did not answer")));
    req.on("error", reject);
    req.end();
  });
}

async function collect() {
  const [version, info, list, images] = await Promise.all([docker("/version"), docker("/info"), docker("/containers/json?all=1"), docker("/images/json")]);
  const created = new Map(images.map((i) => [i.Id, i.Created ? new Date(i.Created * 1000).toISOString() : null]));
  const me = os.hostname();
  const containers = [];
  for (const c of list.slice(0, 500)) {
    let d;
    try { d = await docker(`/containers/${encodeURIComponent(c.Id)}/json`); } catch { continue; }
    const hc = d.HostConfig || {};
    containers.push({
      id: d.Id, name: String(d.Name || "").replace(/^\//, ""), image: d.Config?.Image || c.Image, state: d.State?.Status || c.State,
      // Inside a container, the hostname is the start of its own id.
      self: /^[0-9a-f]{12}$/.test(me) && d.Id.startsWith(me),
      privileged: !!hc.Privileged, user: d.Config?.User || "", networkMode: hc.NetworkMode || "", pidMode: hc.PidMode || "",
      capAdd: hc.CapAdd || [], securityOpt: hc.SecurityOpt || [],
      mounts: (d.Mounts || []).map((m) => ({ source: m.Source || m.Name || "", destination: m.Destination || "", rw: !!m.RW, type: m.Type || "" })),
      ports: Object.entries(d.NetworkSettings?.Ports || {}).flatMap(([k, binds]) => (binds || []).map((b) => ({ hostIp: b.HostIp || "", hostPort: Number(b.HostPort) || 0, containerPort: Number(k.split("/")[0]) || 0, proto: k.split("/")[1] || "tcp" }))),
      restartCount: d.RestartCount || 0, imageCreated: created.get(d.Image) || null,
    });
  }
  return {
    agentVersion: VERSION,
    host: {
      hostname: info.Name || me, os: info.OperatingSystem || `${os.type()} ${os.release()}`, kernel: info.KernelVersion || os.release(),
      docker: version.Version || "", apiVersion: version.ApiVersion || "",
      rootless: (info.SecurityOptions || []).some((o) => /rootless/.test(o)), securityOptions: info.SecurityOptions || [], containersRunning: info.ContainersRunning || 0,
    },
    containers, images: images.length,
  };
}

async function send(report) {
  const r = await fetch(`${URL_BASE}/api/v1/agent/report`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${TOKEN}`, "user-agent": `lucent-agent/${VERSION}` }, body: JSON.stringify(report), signal: AbortSignal.timeout(30000) });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(body.error || `Lucent Shield answered ${r.status}`), { status: r.status, intervalSec: body.intervalSec });
  return body;
}

async function once() {
  const report = await collect();
  const res = await send(report);
  console.log(`lucent-agent: reported ${report.containers.length} containers and ${report.images} images.`);
  return res.intervalSec || 300;
}

async function main() {
  for (;;) {
    let wait = 300;
    try { wait = await once(); }
    catch (e) {
      console.error(`lucent-agent: ${e.message}`);
      if (e.status === 401) { console.error("lucent-agent: the token was refused. Get a new one from Lucent Shield."); if (ONCE) process.exit(1); wait = 3600; }
      else wait = e.intervalSec || 120;
      if (ONCE) process.exit(1);
    }
    if (ONCE) return;
    await new Promise((r) => setTimeout(r, Math.max(30, wait) * 1000));
  }
}
main();
