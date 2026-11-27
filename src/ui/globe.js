"use strict";
// A dotted Earth for the Overview, drawn on a canvas. The continents come from
// a coarse outline (spans of longitude per 5° band of latitude), so it is a
// picture of the world, not a map to navigate by. The points on it are real:
// the AWS regions Lucent Shield checks, and the viewer's own time zone.
window.LucentGlobe = (function () {
  // [northern edge of the band, [lonFrom, lonTo], ...] for each 5° band, north to south.
  const LAND = [
    [85, [-60, -25], [-75, -62]],
    [80, [-73, -15], [-95, -62], [10, 30], [45, 65], [92, 108]],
    [75, [-125, -62], [-72, -18], [52, 70], [95, 115], [138, 150]],
    [70, [-165, -140], [-130, -70], [-58, -20], [18, 32], [55, 180]],
    [65, [-168, -140], [-140, -95], [-88, -62], [-54, -30], [-24, -13], [12, 32], [30, 180], [-180, -170]],
    [60, [-166, -140], [-140, -95], [-78, -64], [-50, -42], [5, 31], [30, 180]],
    [55, [-162, -152], [-135, -94], [-78, -60], [-7, -2], [6, 18], [21, 142], [155, 165]],
    [50, [-130, -56], [-10, 2], [4, 141], [142, 144], [156, 162]],
    [45, [-125, -53], [-5, 30], [41, 47], [53, 140], [140, 146]],
    [40, [-124, -70], [-9, 3], [8, 28], [26, 30], [40, 47], [53, 128], [139, 142]],
    [35, [-123, -76], [-9, 0], [-6, 10], [15, 18], [20, 45], [45, 122], [126, 129], [132, 141]],
    [30, [-120, -80], [-115, -105], [-10, 32], [34, 48], [48, 122], [130, 134]],
    [25, [-114, -97], [-82, -80], [-14, 34], [35, 50], [51, 90], [90, 122]],
    [20, [-106, -97], [-84, -74], [-16, 37], [39, 59], [68, 90], [92, 120]],
    [15, [-105, -88], [-17, 40], [42, 52], [73, 86], [94, 109], [120, 122]],
    [10, [-92, -83], [-17, 51], [74, 80], [98, 109], [122, 126]],
    [5, [-83, -60], [-13, 48], [80, 81], [99, 104], [116, 119], [122, 126]],
    [0, [-80, -50], [-8, 42], [95, 105], [109, 119], [120, 125]],
    [-5, [-80, -35], [9, 41], [100, 118], [120, 123], [131, 150]],
    [-10, [-79, -35], [12, 40], [105, 115], [137, 150]],
    [-15, [-77, -37], [13, 41], [48, 50], [130, 136], [141, 144]],
    [-20, [-75, -39], [12, 41], [44, 50], [122, 146]],
    [-25, [-70, -40], [13, 36], [43, 48], [114, 150]],
    [-30, [-71, -48], [15, 33], [113, 153]],
    [-35, [-72, -51], [17, 30], [115, 124], [135, 152]],
    [-40, [-73, -57], [140, 150], [173, 178]],
    [-45, [-74, -63], [145, 148], [168, 175]],
    [-50, [-75, -65], [166, 170]],
    [-55, [-75, -66]],
    [-60, [-68, -66]],
    [-65, [-65, -55]],
    [-70, [40, 170], [-70, -55], [-180, -140]],
    [-75, [-180, -150], [-150, -60], [-30, 160]],
    [-80, [-150, -60], [-35, 165]],
    [-85, [-180, 180]],
  ];
  const STEP = 2;
  let points = null;
  function landPoints() {
    if (points) return points;
    points = [];
    for (const [top, ...spans] of LAND) {
      for (let lat = top - STEP / 2; lat > top - 5; lat -= STEP) {
        const per = Math.max(1, Math.round(STEP / Math.max(0.2, Math.cos((lat * Math.PI) / 180))));
        for (let lon = -180 + STEP / 2; lon < 180; lon += STEP * (per > 3 ? 2 : 1)) {
          if (spans.some(([a, b]) => lon >= a && lon <= b)) points.push([lat, lon]);
        }
      }
    }
    return points;
  }

  /** Approximate places for AWS regions, for points on the globe. */
  const REGIONS = {
    "us-east-1": [38.9, -77.4], "us-east-2": [40, -83], "us-west-1": [37.4, -122], "us-west-2": [45.8, -119.7], "ca-central-1": [45.5, -73.6],
    "sa-east-1": [-23.5, -46.6], "eu-west-1": [53.3, -6.3], "eu-west-2": [51.5, -0.1], "eu-west-3": [48.9, 2.3], "eu-central-1": [50.1, 8.7],
    "eu-central-2": [47.4, 8.5], "eu-north-1": [59.3, 18], "eu-south-1": [45.5, 9.2], "eu-south-2": [41.6, -0.9], "af-south-1": [-33.9, 18.4],
    "me-south-1": [26.1, 50.6], "me-central-1": [24.5, 54.4], "il-central-1": [32.1, 34.8], "ap-south-1": [19.1, 72.9], "ap-south-2": [17.4, 78.5],
    "ap-southeast-1": [1.35, 103.8], "ap-southeast-2": [-33.9, 151.2], "ap-southeast-3": [-6.2, 106.8], "ap-southeast-4": [-37.8, 145], "ap-northeast-1": [35.7, 139.7],
    "ap-northeast-2": [37.6, 127], "ap-northeast-3": [34.7, 135.5], "ap-east-1": [22.3, 114.2],
  };
  /** The viewer's time zone, when it is one we know. */
  const ZONES = { "Africa/Lagos": [6.5, 3.4], "Africa/Accra": [5.6, -0.2], "Africa/Nairobi": [-1.3, 36.8], "Africa/Johannesburg": [-26.2, 28], "Africa/Cairo": [30, 31.2], "Africa/Conakry": [9.5, -13.7], "Africa/Abidjan": [5.3, -4], "Africa/Dakar": [14.7, -17.4], "Africa/Kigali": [-1.9, 30.1], "Europe/London": [51.5, -0.1], "Europe/Paris": [48.9, 2.3], "Europe/Berlin": [52.5, 13.4], "America/New_York": [40.7, -74], "America/Chicago": [41.9, -87.6], "America/Los_Angeles": [34, -118.2], "America/Toronto": [43.7, -79.4], "Asia/Dubai": [25.2, 55.3], "Asia/Kolkata": [28.6, 77.2], "Asia/Singapore": [1.35, 103.8], "Asia/Tokyo": [35.7, 139.7], "Australia/Sydney": [-33.9, 151.2] };
  const here = () => { try { return ZONES[Intl.DateTimeFormat().resolvedOptions().timeZone] || null; } catch { return null; } };

  const rad = (d) => (d * Math.PI) / 180;
  function mount(canvas, opts) {
    const ctx = canvas.getContext("2d");
    const pts = landPoints();
    const home = here();
    const sites = (opts.regions || []).map((r) => REGIONS[r]).filter(Boolean);
    const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let spin = home ? -home[1] - 15 : -10, raf = 0, alive = true, last = 0;
    const tilt = rad(22); // looking slightly from the north, where most land is
    const css = getComputedStyle(document.documentElement);
    const green = (css.getPropertyValue("--green") || "#2fe6a6").trim();

    function size() {
      const r = canvas.getBoundingClientRect(), dpr = Math.min(2, window.devicePixelRatio || 1);
      canvas.width = Math.round(r.width * dpr); canvas.height = Math.round(r.height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      return r;
    }
    let box = size();
    function project(lat, lon, R, cx, cy) {
      const la = rad(lat), lo = rad(lon + spin);
      const x = Math.cos(la) * Math.sin(lo), y = Math.sin(la), z = Math.cos(la) * Math.cos(lo);
      const y2 = y * Math.cos(tilt) - z * Math.sin(tilt), z2 = y * Math.sin(tilt) + z * Math.cos(tilt);
      return [cx + x * R, cy - y2 * R, z2];
    }
    function arc(a, b, R, cx, cy, t) {
      // Great-circle path between two points, lifted off the surface.
      const toV = ([la, lo]) => [Math.cos(rad(la)) * Math.cos(rad(lo)), Math.cos(rad(la)) * Math.sin(rad(lo)), Math.sin(rad(la))];
      const A = toV(a), B = toV(b), N = 40, path = [];
      for (let i = 0; i <= N; i++) {
        const f = i / N, v = A.map((c, k) => c * (1 - f) + B[k] * f), m = Math.hypot(...v);
        const lat = Math.asin(v[2] / m) * 180 / Math.PI, lon = Math.atan2(v[1], v[0]) * 180 / Math.PI;
        const lift = 1 + 0.18 * Math.sin(Math.PI * f);
        const [x, y, z] = project(lat, lon, R * lift, cx, cy);
        path.push([x, y, z]);
      }
      ctx.lineWidth = 1.2;
      for (let i = 1; i < path.length; i++) {
        if (path[i][2] < -0.05 && path[i - 1][2] < -0.05) continue;
        ctx.strokeStyle = `rgba(47,230,166,${0.25 + 0.35 * Math.max(0, path[i][2])})`;
        ctx.beginPath(); ctx.moveTo(path[i - 1][0], path[i - 1][1]); ctx.lineTo(path[i][0], path[i][1]); ctx.stroke();
      }
      const p = path[Math.floor(((t / 2400) % 1) * N)];
      if (p && p[2] > 0) { ctx.fillStyle = "#e9fff6"; ctx.beginPath(); ctx.arc(p[0], p[1], 2.2, 0, Math.PI * 2); ctx.fill(); }
    }
    function draw(t) {
      if (!alive) return;
      const w = box.width, h = box.height, R = Math.min(w, h) * 0.42, cx = w / 2, cy = h / 2 + h * 0.04;
      ctx.clearRect(0, 0, w, h);
      const glow = ctx.createRadialGradient(cx, cy, R * 0.85, cx, cy, R * 1.35);
      glow.addColorStop(0, "rgba(47,230,166,0.18)"); glow.addColorStop(1, "rgba(47,230,166,0)");
      ctx.fillStyle = glow; ctx.beginPath(); ctx.arc(cx, cy, R * 1.35, 0, Math.PI * 2); ctx.fill();
      const sea = ctx.createRadialGradient(cx - R * 0.35, cy - R * 0.4, R * 0.1, cx, cy, R);
      sea.addColorStop(0, "#0f3a5c"); sea.addColorStop(0.7, "#0a2238"); sea.addColorStop(1, "#071526");
      ctx.fillStyle = sea; ctx.beginPath(); ctx.arc(cx, cy, R, 0, Math.PI * 2); ctx.fill();
      ctx.strokeStyle = "rgba(47,230,166,0.35)"; ctx.lineWidth = 1; ctx.stroke();
      for (const [lat, lon] of pts) {
        const [x, y, z] = project(lat, lon, R, cx, cy);
        if (z <= 0) continue;
        ctx.fillStyle = `rgba(80,240,170,${0.3 + 0.7 * z})`;
        ctx.beginPath(); ctx.arc(x, y, 0.8 + 0.7 * z, 0, Math.PI * 2); ctx.fill();
      }
      if (home) for (const s of sites) arc(home, s, R, cx, cy, t);
      for (const s of sites.concat(home ? [home] : [])) {
        const [x, y, z] = project(s[0], s[1], R, cx, cy);
        if (z <= 0) continue;
        const pulse = still ? 0 : (t / 1400) % 1;
        ctx.strokeStyle = `rgba(47,230,166,${0.6 * (1 - pulse)})`; ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.arc(x, y, 4 + pulse * 10, 0, Math.PI * 2); ctx.stroke();
        ctx.fillStyle = s === home ? "#ffffff" : green; ctx.beginPath(); ctx.arc(x, y, 3.2, 0, Math.PI * 2); ctx.fill();
      }
      if (!still) { if (last) spin += Math.min(50, t - last) * 0.004; last = t; raf = requestAnimationFrame(draw); }
    }
    const onResize = () => { box = size(); if (still) draw(0); };
    window.addEventListener("resize", onResize);
    const onVis = () => { if (document.hidden) { cancelAnimationFrame(raf); last = 0; } else if (!still && alive) raf = requestAnimationFrame(draw); };
    document.addEventListener("visibilitychange", onVis);
    still ? draw(0) : (raf = requestAnimationFrame(draw));
    return { stop() { alive = false; cancelAnimationFrame(raf); window.removeEventListener("resize", onResize); document.removeEventListener("visibilitychange", onVis); }, hasHome: !!home };
  }
  return { mount };
})();
