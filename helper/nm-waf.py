#!/usr/bin/env python3
"""nginx-manager WAF event forwarder.

Runs on each nginx server (systemd unit nginx-manager-waf). Follows the ModSecurity audit log
(JSON, one transaction per line) and sends a compact summary of every flagged request to
nginx-manager over UDP syslog (tag nginx_waf) — rule ids, messages, host, path, client — so
exclusions can be tuned from the WAF tab. Request bodies, cookies and other headers are never sent.

Where to report and which audit log to follow come from forwarder.json, written by nginx-manager
through NGINX Agent; without it the forwarder idles. Python 3 standard library only.
"""

import json
import os
import re
import socket
import subprocess
import sys
import time

VERSION = "1.2"
CONFIG = sys.argv[1] if len(sys.argv) > 1 else "/etc/nginx/nginx-manager/modsec/forwarder.json"
HOSTNAME = socket.gethostname().split(".")[0] or "nginx"
MAX_PER_SEC = 20           # flood guard: an attack burst is summarised, not relayed line by line
MAX_RULES = 12
MAX_LINE = 1 << 20         # skip absurdly long audit records


def load():
    try:
        with open(CONFIG, encoding="utf-8") as f:
            cfg = json.load(f)
        return cfg if cfg.get("report") else None
    except (OSError, ValueError):
        return None


def clip(v, n):
    v = "" if v is None else str(v)
    return v if len(v) <= n else v[: n - 1] + "…"


def header(headers, name):
    for k, v in (headers or {}).items():
        if k.lower() == name:
            return v
    return ""


# Secrets in matched data are masked here, before anything leaves the server (same rules as lib/modsec.js)
SECRET_TARGET = re.compile(
    r"^(?:REQUEST_COOKIES(?:_NAMES)?(?::|$)"
    r"|REQUEST_HEADERS:(?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token|x-emby-token|x-emby-authorization|x-mediabrowser-token)$"
    r"|(?:ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|REQUEST_HEADERS|XML|JSON):.*(?:pass|pwd|token|secret|api_?key|apikey|auth|session|sid|otp|totp|code|credential|private))",
    re.I)
MATCHED = re.compile(r"^Matched Data: ([\s\S]*?) found within ([A-Za-z_]+(?::[^:\s]*)?): ([\s\S]*)$")
TXID = re.compile(r"^[0-9a-f]{32}-(.+)$")


def redact(data):
    s = "" if data is None else str(data)
    m = MATCHED.match(s)
    if not m:
        return "[masked]" if re.search(r"(?:authorization|cookie|password|token)\s*[:=]", s, re.I) else s
    return "Matched Data: [masked] found within %s: [masked]" % m.group(2) if SECRET_TARGET.match(m.group(2)) else s


def summarise(rec):
    t = rec.get("transaction") or {}
    req = t.get("request") or {}
    res = t.get("response") or {}
    rules = []
    for m in t.get("messages") or []:
        d = m.get("details") or {}
        rid = str(d.get("ruleId") or "")
        if not rid:
            continue
        rules.append({
            "id": rid,
            "msg": clip(m.get("message"), 200),
            "data": clip(redact(d.get("data")), 200),
            "sev": str(d.get("severity") or ""),
            "tags": [x for x in (d.get("tags") or []) if isinstance(x, str) and x.startswith(("attack-", "paranoia-level/"))][:4],
        })
        if len(rules) >= MAX_RULES:
            break
    if not rules:
        return None
    uri = str(req.get("uri") or "")
    return {
        "waf": VERSION,
        "id": clip(t.get("unique_id"), 64),
        "ts": clip(t.get("time_stamp"), 40),
        "ip": clip(t.get("client_ip"), 64),
        # request headers aren't logged by default; the host then comes from modsecurity_transaction_id "$request_id-$host"
        "host": clip(header(req.get("headers"), "host") or (TXID.match(str(t.get("unique_id") or "")) or [None, ""])[1], 200),
        "method": clip(req.get("method"), 16),
        "path": clip(uri.split("?", 1)[0], 300),
        "status": res.get("http_code") or 0,
        "rules": rules,
    }


STATE = "/var/lib/nginx-manager/modsecurity.state"
ERROR = "/var/lib/nginx-manager/modsecurity.error"
CRS_LINK = "/usr/local/share/nginx-manager/modsec/crs"
HEARTBEAT = 60


def nginx_version():
    for exe in ("/usr/sbin/nginx", "/usr/local/sbin/nginx", "/usr/local/nginx/sbin/nginx"):
        if os.path.exists(exe):
            try:
                out = subprocess.run([exe, "-v"], capture_output=True, text=True, timeout=5).stderr
                m = re.search(r"nginx/([0-9.]+)", out)
                return m.group(1) if m else ""
            except (OSError, subprocess.SubprocessError):
                return ""
    return ""


def running_stale():
    # the master still runs a binary that an upgrade replaced (restart/USR2 pending)
    for pid_file in ("/run/nginx.pid", "/var/run/nginx.pid"):
        try:
            with open(pid_file) as f:
                return os.readlink("/proc/%d/exe" % int(f.read().strip())).endswith("(deleted)")
        except (OSError, ValueError):
            continue
    return None


def heartbeat():
    st = {}
    try:
        with open(STATE, encoding="utf-8") as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                st[k] = v
    except OSError:
        pass
    err = ""
    try:
        with open(ERROR, encoding="utf-8") as f:
            err = f.read().strip()[:400]
    except OSError:
        pass
    try:
        crs = os.path.basename(os.readlink(CRS_LINK)).replace("crs-", "")
    except OSError:
        crs = ""
    return {"waf": VERSION, "hb": {
        "nginx": nginx_version(), "built": st.get("nginx_version", ""), "method": st.get("method", ""),
        "lib": st.get("libmodsecurity", "")[:80], "connector": st.get("connector", ""), "crs": crs,
        "error": err, "stale": running_stale(),
    }}


def send(sock, addr, payload):
    stamp = time.strftime("%b %d %H:%M:%S")
    msg = "<132>%s %s %s: %s" % (stamp, HOSTNAME, "nginx_waf", json.dumps(payload, separators=(",", ":")))
    try:
        sock.sendto(msg.encode("utf-8")[:8000], addr)
    except OSError:
        pass


class Follower:
    """tail -F: survives copytruncate and rename-style rotation."""

    def __init__(self, path):
        self.path, self.f, self.ino, self.buf = path, None, None, b""

    def _open(self, at_end):
        try:
            self.f = open(self.path, "rb")
        except OSError:
            self.f = None
            return
        self.ino = os.fstat(self.f.fileno()).st_ino
        if at_end:
            self.f.seek(0, os.SEEK_END)

    def lines(self):
        if self.f is None:
            self._open(at_end=self.ino is None)   # first open: start at the end; after rotation: from the top
            if self.f is None:
                return []
        try:
            st = os.stat(self.path)
            if st.st_ino != self.ino:               # renamed away: drain, then reopen the new file
                rest = self.f.read()
                self.f.close()
                self._open(at_end=False)
                chunk = rest + (self.f.read() if self.f else b"")
            else:
                if st.st_size < self.f.tell():      # truncated (copytruncate)
                    self.f.seek(0)
                    self.buf = b""
                chunk = self.f.read()
        except OSError:
            self.f = None
            return []
        if not chunk:
            return []
        data = self.buf + chunk
        parts = data.split(b"\n")
        self.buf = parts.pop()
        if len(self.buf) > MAX_LINE:
            self.buf = b""
        return parts


def main():
    sock, follower, path = None, None, None
    window, sent, dropped = int(time.time()), 0, 0
    last_hb = 0
    while True:
        cfg = load()
        if not cfg:
            time.sleep(15)
            continue
        want = cfg.get("auditLog") or "/var/log/nginx-manager/modsec_audit.log"
        if want != path:
            path, follower = want, Follower(want)
        host, port = cfg["report"]["host"], int(cfg["report"]["port"])
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        if sock is None or sock.family != family:
            sock = socket.socket(family, socket.SOCK_DGRAM)
        if time.time() - last_hb >= HEARTBEAT:
            last_hb = time.time()
            send(sock, (host, port), heartbeat())
        for raw in follower.lines():
            if not raw.strip() or len(raw) > MAX_LINE:
                continue
            try:
                ev = summarise(json.loads(raw))
            except (ValueError, AttributeError, TypeError):
                continue
            if not ev:
                continue
            now = int(time.time())
            if now != window:
                if dropped:
                    send(sock, (host, port), {"waf": VERSION, "dropped": dropped})
                window, sent, dropped = now, 0, 0
            if sent >= MAX_PER_SEC:
                dropped += 1
                continue
            sent += 1
            send(sock, (host, port), ev)
        time.sleep(1)


if __name__ == "__main__":
    if os.environ.get("NM_WAF_ONCE"):        # debugging: summarise a file and print, send nothing
        with open(sys.argv[1], encoding="utf-8") as f:
            for line in f:
                try:
                    print(json.dumps(summarise(json.loads(line))))
                except ValueError:
                    pass
    else:
        main()
