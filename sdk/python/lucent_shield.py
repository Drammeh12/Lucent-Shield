"""Lucent Shield SDK for Python (3.8 or newer). One file, standard library only.

Tells Lucent Shield's Detective what your application sees: failed and
successful sign-ins, refused requests and errors. Every 30 seconds it sends a
summary: counts, the busiest addresses and a few examples. It never sends
request bodies, headers, cookies or query strings, and user names are hashed
with your app key before they leave your server.

    from lucent_shield import LucentShield
    shield = LucentShield(url="https://shield.example.com", key=os.environ["LUCENT_APP_KEY"])
    shield.login_failed(user=username, ip=request_ip)     # in your sign-in view
    shield.login_succeeded(user=username, ip=request_ip)
    shield.access_denied(ip=request_ip, path=request_path)
    shield.error(exc, path=request_path)

If Lucent Shield cannot be reached, events are dropped, and your application is
never slowed down or stopped.
"""
import hashlib
import hmac
import json
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"
KINDS = ("loginFailed", "loginSucceeded", "accessDenied", "error")


def _now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class LucentShield:
    def __init__(self, url, key, flush_seconds=30, enabled=True):
        self.url = str(url or "").rstrip("/")
        self.key = str(key or "")
        self.enabled = bool(enabled and self.url and self.key)
        if self.enabled and not (self.url.startswith("https://") or self.url.startswith("http://127.0.0.1") or self.url.startswith("http://localhost")):
            self.enabled = False
        self._lock = threading.Lock()
        self._reset()
        self._interval = max(5, flush_seconds)
        self._timer = None
        if self.enabled:
            self._schedule()

    def _schedule(self):
        self._timer = threading.Timer(self._interval, self._tick)
        self._timer.daemon = True
        self._timer.start()

    def _tick(self):
        try:
            self.flush()
        finally:
            if self.enabled:
                self._schedule()

    def _reset(self):
        self._from = _now()
        self._counts = {k: 0 for k in KINDS}
        self._sources = {}
        self._users = set()
        self._errors = {}
        self._samples = []

    def hash_user(self, user):
        """A short, one-way fingerprint of a user name: Lucent Shield can count accounts, never read them."""
        if user is None or user == "":
            return ""
        return hmac.new(self.key.encode(), str(user).lower().encode(), hashlib.sha256).hexdigest()[:16]

    def _record(self, kind, ip="", user=None, path="", status=0):
        if not self.enabled:
            return
        with self._lock:
            self._counts[kind] += 1
            addr = str(ip or "")[:64]
            h = self.hash_user(user)
            if addr and kind != "error" and (addr in self._sources or len(self._sources) < 500):
                s = self._sources.setdefault(addr, {"ip": addr, "loginFailed": 0, "loginSucceeded": 0, "accessDenied": 0, "users": set()})
                if kind in s:
                    s[kind] += 1
                if h and kind == "loginFailed":
                    s["users"].add(h)
            if h and len(self._users) < 5000:
                self._users.add(h)
            if len(self._samples) < 10:
                self._samples.append({"at": _now(), "kind": kind, "ip": addr, "path": str(path or "").split("?")[0][:160], "status": int(status or 0)})

    def login_failed(self, user=None, ip=""):
        self._record("loginFailed", ip=ip, user=user)

    def login_succeeded(self, user=None, ip=""):
        self._record("loginSucceeded", ip=ip, user=user)

    def access_denied(self, ip="", path="", user=None, status=403):
        self._record("accessDenied", ip=ip, user=user, path=path, status=status)

    def error(self, exc=None, path=""):
        if not self.enabled:
            return
        self._record("error", path=path)
        name = type(exc).__name__ if isinstance(exc, BaseException) else "Error"
        message = str(exc if exc is not None else "").split("\n")[0][:160]
        with self._lock:
            k = name + "|" + message
            e = self._errors.get(k) or {"name": name[:60], "message": message, "count": 0, "path": str(path or "").split("?")[0][:160]}
            e["count"] += 1
            if len(self._errors) < 50 or k in self._errors:
                self._errors[k] = e

    def summary(self):
        sources = sorted(
            ({"ip": s["ip"], "loginFailed": s["loginFailed"], "loginSucceeded": s["loginSucceeded"], "accessDenied": s["accessDenied"], "users": len(s["users"])} for s in self._sources.values()),
            key=lambda s: -(s["loginFailed"] + s["accessDenied"]))[:10]
        errors = sorted(self._errors.values(), key=lambda e: -e["count"])[:5]
        return {"sdk": "python/" + VERSION, "from": self._from, "to": _now(), "counts": dict(self._counts), "users": len(self._users), "sources": sources, "errors": errors, "samples": list(self._samples)}

    def flush(self):
        """Sends what has been seen since the last send. Nothing is sent when nothing happened."""
        if not self.enabled:
            return None
        with self._lock:
            if not any(self._counts.values()):
                return None
            body = self.summary()
            self._reset()
        req = urllib.request.Request(self.url + "/api/v1/sdk/events", data=json.dumps(body).encode(), method="POST",
                                     headers={"content-type": "application/json", "authorization": "Bearer " + self.key, "user-agent": "lucent-shield-python/" + VERSION})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return json.loads(r.read().decode() or "null")
        except urllib.error.HTTPError as e:
            if e.code == 401:
                self.close()
            return None
        except Exception:
            return None

    def close(self):
        self.enabled = False
        if self._timer:
            self._timer.cancel()
