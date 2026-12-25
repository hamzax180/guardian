"""Turn one raw log record into events. Everything here is attacker-controlled input."""
from __future__ import annotations

import json
import re
import threading
import time
from collections import Counter, OrderedDict, deque
from datetime import datetime

from .events import Event, clean_ip, redact
from .rules import inspect

# --- web access logs (nginx/Apache "combined", with or without a leading vhost) ---
_ACCESS = re.compile(
    r'^(?:[\w.*-]+:\d+ )?(?P<ip>[0-9a-fA-F.:]+) \S+ .{1,200}? \[(?P<time>[^\]]{10,40})\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) \S+'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?')
_LOGIN_PATH = re.compile(r"/(?:wp-login\.php|xmlrpc\.php|login|signin|sign-in|auth|session|administrator|user/login)\b", re.I)

_WP_ADMIN = re.compile(r"/wp-admin/(?!admin-ajax\.php|load-|css/|js/|images/)(?:[\w-]+\.php)?$")
_NUMBERED = re.compile(r"(?i)(?:/|[?&])(orders?|invoices?|users?|accounts?|customers?|profiles?|payments?|documents?|tickets?|messages?|"
                       r"patients?|bookings?)(?:/|_?id=|=)(\d{1,15})\b")
SECRET_PATH = re.compile(r"(?i)/\.env[\w.-]*$|/\.git/(?:config|HEAD)$|/\.aws/credentials$|/\.htpasswd$|/id_(?:rsa|ed25519)$|"
                         r"\.(?:sql|sql\.gz|dump|bak|old|pem|key|sqlite3?)$|/wp-config\.php[~.\w]+$|/[\w.-]*(?:backup|dump)[\w.-]*\.(?:zip|tar\.gz|tgz|gz)$")


def _clf_time(value: str) -> float:
    try:
        return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        return time.time()


def _header(headers: dict, name: str) -> str:
    """Servers disagree on the case of header names, and on whether a value is a list."""
    for key, value in headers.items():
        if str(key).lower() == name.lower():
            value = value[0] if isinstance(value, list) and value else value
            return value if isinstance(value, str) else ""
    return ""


class AccessLog:
    """Signature matches, plus three behaviours that no single request reveals."""
    MAX_CLIENTS = 20000

    def __init__(self):
        self.missing: OrderedDict[str, dict[str, float]] = OrderedDict()
        self.logins: OrderedDict[str, deque] = OrderedDict()
        self.requests: OrderedDict[str, deque] = OrderedDict()
        self.numbers: OrderedDict[str, dict[str, float]] = OrderedDict()
        self.failed: OrderedDict[str, deque] = OrderedDict()
        self.secret_hits: deque = deque(maxlen=200)  # for leaks.py, which checks what was really sent
        self.self_check = ""  # the name leaks.py uses when it visits this website itself
        self.totals: Counter = Counter()  # for baseline.py, which learns what normal looks like
        self.totals_lock = threading.Lock()

    def take_totals(self) -> dict[str, int]:
        with self.totals_lock:
            totals, self.totals = dict(self.totals), Counter()
        return totals

    def _slot(self, table: OrderedDict, ip: str, factory):
        if ip not in table:
            table[ip] = factory()
            if len(table) > self.MAX_CLIENTS:
                table.popitem(last=False)
        table.move_to_end(ip)
        return table[ip]

    def parse(self, line: str) -> list[Event]:
        if line.startswith("{"):
            return self._parse_caddy(line)
        m = _ACCESS.match(line)
        ip = m and clean_ip(m["ip"])
        if not ip:
            return []
        method, _, rest = m["request"].partition(" ")
        return self.visit(ip, _clf_time(m["time"]), method, rest.rsplit(" HTTP/", 1)[0], int(m["status"]),
                          m["agent"] or "", m["referer"] or "", m["request"])

    def _parse_caddy(self, line: str) -> list[Event]:
        if '"http.log.access' not in line:
            return []
        try:
            record = json.loads(line)
            req = record["request"]
            # client_ip is the visitor behind a proxy that the Caddyfile trusts; otherwise both are the same
            ip = clean_ip(req.get("client_ip") or req["remote_ip"])
            headers, status = req.get("headers") or {}, int(record["status"])
            method, target = str(req["method"]), str(req["uri"])
            ts = record.get("ts")
        except (ValueError, KeyError, TypeError, AttributeError):
            return []
        if not ip:
            return []
        return self.visit(ip, ts if isinstance(ts, (int, float)) else time.time(), method, target, status,
                          _header(headers, "User-Agent"), _header(headers, "Referer"), f"{method} {target}")

    def parse_docker(self, line: str) -> list[Event]:
        """One line of a container's log. Docker wraps whatever the program printed in JSON."""
        try:
            text = json.loads(line)["log"]
        except (ValueError, KeyError, TypeError):
            return []
        return self.parse(text.rstrip("\n")) if isinstance(text, str) else []

    def _login(self, ip: str, ts: float, path: str, status: int, detail) -> list[Event]:
        """Did this login work? WordPress shows the form again with 200 when the password was wrong."""
        wordpress = "wp-login.php" in path
        if status == 200 if wordpress else status in (400, 401, 403, 422, 429):
            self._slot(self.failed, ip, lambda: deque(maxlen=50)).append(ts)
            return [Event("web", "guess", "Password guessing on a website login", "info", 0, ip, ts=ts, guess="website")]
        wrong = [t for t in self.failed.get(ip, ()) if t > ts - 3600]
        if (status in (302, 303) if wordpress else status in (200, 201, 204, 302, 303)) and len(wrong) >= 10:
            self.failed.pop(ip, None)
            return [Event("web", "guessed-login", f"A website login worked after {len(wrong)} wrong passwords", "high", 0, ip, ts=ts,
                          detail={**detail(), "advice": "Find out which account signed in at this time and reset its password."},
                          action={"type": "block", "ip": ip})]
        return []

    def visit(self, ip: str, ts: float, method: str, target: str, status: int, agent: str, referer: str,
              request: str) -> list[Event]:
        if self.self_check and agent == self.self_check:
            return []
        if status in (200, 206) and method == "GET" and SECRET_PATH.search(target.split("?", 1)[0]):
            self.secret_hits.append((target.split("?", 1)[0][:300], ip, ts))
        with self.totals_lock:
            self.totals["requests"] += 1
            self.totals["errors"] += status >= 500
            self.totals["logins"] += method == "POST" and bool(_LOGIN_PATH.search(target))
        events = []

        def detail() -> dict:  # only worked out for lines that matter; most do not
            return {"request": redact(request), "status": status, "agent": redact(agent, 200)}

        hits = inspect(target, agent, referer)
        if hits:
            top = hits[0]
            # A 500 right after an injection payload suggests it reached the database or the app.
            broke = 500 <= status < 600 and top.category in ("sqli", "nosqli", "rce", "xxe")
            noise = top.category in ("probe", "scanner", "ai-bait")
            events.append(Event("web", top.category, top.title + (" - the app returned an error" if broke else ""),
                                "high" if broke else "low" if noise else "medium",
                                min(150, top.score + 20 * (len(hits) - 1)), ip, ts=ts,
                                detail={**detail(), "rules": [h.id for h in hits][:8]}))
        events += self._behaviour(ip, ts, method, target, status, detail)
        return events

    def _behaviour(self, ip: str, ts: float, method: str, target: str, status: int, detail) -> list[Event]:
        events = []
        path = target.split("?", 1)[0][:300]
        if status in (404, 403, 400):
            seen = self._slot(self.missing, ip, dict)
            seen[path] = ts
            if len(seen) >= 40:
                for old in [p for p, t in seen.items() if t < ts - 120]:
                    del seen[old]
                if len(seen) >= 40:
                    seen.clear()
                    events.append(Event("web", "scan", "Scanning the website for hidden pages", "low", 100, ip,
                                        detail=detail(), ts=ts))
        if method == "POST" and _LOGIN_PATH.search(path):
            events += self._login(ip, ts, path, status, detail)
            times = self._slot(self.logins, ip, lambda: deque(maxlen=20))
            times.append(ts)
            if len(times) == 20 and ts - times[0] <= 60:
                times.clear()
                events.append(Event("web", "bruteforce", "Password guessing on a website login", "medium", 100, ip,
                                    detail=detail(), ts=ts))
        elif status == 200 and method == "GET" and _WP_ADMIN.search(path):
            # WordPress sends visitors who are not signed in elsewhere, so 200 means an administrator is inside
            events.append(Event("web", "account-login", "WordPress admin area opened", "info", 0, ip, ts=ts, subject="wp-admin",
                                detail={"user": "WordPress", "role": "admin"}))
        elif status == 200 and (m := _NUMBERED.search(target)):
            ids = self._slot(self.numbers, ip, dict)
            ids[f"{m[1].lower()}/{m[2]}"] = ts
            if len(ids) >= 100:
                for old in [i for i, t in ids.items() if t < ts - 600]:
                    del ids[old]
                if len(ids) >= 100:
                    ids.clear()
                    events.append(Event("web", "walking", "Opening other people's records one by one", "medium", 0, ip, ts=ts, detail={
                        **detail(), "different_numbers_in_10_minutes": 100,
                        "note": "Check that your app only shows a visitor their own records. A search engine can also cause this."}))
        times = self._slot(self.requests, ip, lambda: deque(maxlen=1000))
        times.append(ts)
        if len(times) == 1000 and ts - times[0] <= 10:
            times.clear()
            events.append(Event("web", "flood", "Request flood (1000 requests in 10 seconds)", "medium", 100, ip,
                                detail=detail(), ts=ts))
        return events


# --- Web firewall audit logs: ModSecurity v3 (nginx), v2 (Apache) and Coraza (Caddy) use different JSON ---
_TAG = re.compile(r'\[tag "attack-([\w-]+)"\]')
_FIELD = {k: re.compile(rf'\[{k} "((?:[^"\\]|\\.)*)"\]') for k in ("id", "msg", "data")}
_WAF_KINDS = {"sqli": "sqli", "xss": "xss", "rce": "rce", "lfi": "lfi", "rfi": "lfi", "injection-php": "rce",
              "injection-java": "rce", "injection-generic": "rce", "ssrf": "ssrf", "fixation": "session",
              "reputation-scanner": "scanner"}
_WAF_TITLES = {"sqli": "SQL injection", "xss": "Cross-site scripting", "rce": "Code or command injection",
               "lfi": "File access attack", "ssrf": "Server-side request forgery", "session": "Session attack",
               "scanner": "Attack tool"}


def _from_text(text: str) -> tuple[str, str, str, list[str]]:
    get = {k: (r.search(text) or [None, ""])[1] for k, r in _FIELD.items()}
    return get["id"], get["msg"], get["data"], _TAG.findall(text)


def parse_modsec(line: str) -> list[Event]:
    try:
        record = json.loads(line)
        tx = record["transaction"]
    except (ValueError, KeyError, TypeError):
        return []
    if not isinstance(tx, dict):
        return []
    found: list[tuple[str, str, str, list[str]]] = []  # rule id, message, data, attack tags
    if "client_ip" in tx:
        ip, status = clean_ip(tx["client_ip"]), (tx.get("response") or {}).get("http_code")
        req = tx.get("request") or {}
        request, agent = f"{req.get('method')} {req.get('uri')}", _header(req.get("headers") or {}, "User-Agent")
        for msg in tx.get("messages") or []:
            d = msg.get("details") or {}
            tags = [t[7:] for t in d.get("tags", []) if t.startswith("attack-")]
            found.append((d.get("ruleId", ""), msg.get("message", ""), d.get("data", ""), tags))
        blocked = status == 403 or tx.get("is_interrupted") is True
        for msg in record.get("messages") or []:  # Coraza
            found.append(_from_text(str((msg or {}).get("error_message") or "")))
        if blocked and not status:
            status = 403
    else:
        ip = clean_ip(tx.get("remote_address", ""))
        req = record.get("request", {})
        request, agent = req.get("request_line", ""), _header(req.get("headers") or {}, "User-Agent")
        texts = record.get("audit_data", {}).get("messages") or []
        blocked = any(t.startswith("Access denied") for t in texts)
        status = 403 if blocked else None
        found += [_from_text(text) for text in texts]
    # 949/959/980 only add up the score of the other rules
    found = [f for f in found if f[0] and not f[0].startswith(("949", "959", "980"))]
    if not ip or not found:
        return []
    kinds = [_WAF_KINDS[t] for f in found for t in f[3] if t in _WAF_KINDS]
    detail = {"request": redact(request), "agent": redact(agent, 200), "status": status,
              "waf_blocked": blocked, "rules": [f"{f[0]} {f[1]}"[:120] for f in found][:8],
              "matched": redact(found[0][2], 300)}
    if not kinds:
        return [Event("waf", "protocol", f"Malformed request: {redact(found[0][1], 100)}", "info", 5, ip, detail=detail)]
    kind = max(set(kinds), key=kinds.count)
    title = f"{_WAF_TITLES[kind]} {'blocked' if blocked else 'detected'} by the web firewall"
    return [Event("waf", kind, title, "low" if kind == "scanner" else "medium",
                  60 if len(found) > 1 else 40, ip, detail=detail)]


# --- SSH ---
# Anchored at the end: usernames are attacker-chosen and may contain a fake "from 1.2.3.4".
_SSH = [
    (re.compile(r"^Failed (?:password|keyboard-interactive/pam) for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?$"), 20),
    (re.compile(r"^Invalid user (?P<user>.*) from (?P<ip>\S+) port \d+$"), 20),
    (re.compile(r"^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+ ssh2(?: \[preauth\])?$"), 40),
    (re.compile(r"^(?:Connection (?:closed|reset)|Disconnected) (?:by|from) (?:authenticating|invalid) user (?P<user>.*) (?P<ip>\S+) port \d+ \[preauth\]$"), 10),
]
_SSH_OK = re.compile(r"^Accepted (?P<method>\S+) for (?P<user>.+) from (?P<ip>\S+) port \d+ ssh2(?:: .*)?$")


def parse_sshd(message: str, ts: float | None = None) -> list[Event]:
    ts = ts or time.time()
    m = _SSH_OK.match(message)
    if m and (ip := clean_ip(m["ip"])):
        user = redact(m["user"], 64)
        return [Event("ssh", "login", f"New SSH login as {user}", "medium", 0, ip, ts=ts,
                      detail={"user": user, "method": m["method"]})]
    for pattern, score in _SSH:
        m = pattern.match(message)
        if m and (ip := clean_ip(m["ip"])):
            # sshd writes two or three lines for one attempt; only this one counts as a wrong password
            return [Event("ssh", "bruteforce", "SSH password guessing", "low", score, ip, ts=ts,
                          detail={"user": redact(m["user"], 64)}, guess="ssh" if pattern is _SSH[0][0] else "")]
    return []


def parse_journal(line: str, parse=parse_sshd) -> list[Event]:
    try:
        record = json.loads(line)
        message, ts = record["MESSAGE"], int(record["__REALTIME_TIMESTAMP"]) / 1e6
    except (ValueError, KeyError, TypeError):
        return []
    return parse(message, ts) if isinstance(message, str) else []


# --- Suricata ---
def parse_suricata(line: str, is_own=lambda ip: False) -> list[Event]:
    if '"event_type":"alert"' not in line:
        return []
    try:
        record = json.loads(line)
        alert, src, dst = record["alert"], clean_ip(record["src_ip"]), clean_ip(record["dest_ip"])
        level = int(alert.get("severity", 3))
        ts = datetime.strptime(record["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except (ValueError, KeyError, TypeError):
        return []
    signature = redact(alert.get("signature", "?"), 150)
    detail = {"signature": signature, "category": alert.get("category"), "sid": alert.get("signature_id"),
              "from": f"{src}:{record.get('src_port')}", "to": f"{dst}:{record.get('dest_port')}",
              "proto": record.get("proto")}
    if not src or not dst or level > 3:
        return []
    outbound = is_own(src) and not is_own(dst)
    if outbound and record.get("direction") != "to_client":
        # This server is the one talking: malware calling home, not someone knocking.
        return [Event("suricata", "outbound", f"Suspicious outgoing traffic: {signature}",
                      {1: "critical", 2: "medium"}.get(level, "info"), subject=str(alert.get("signature_id")),
                      detail=detail, ts=ts)]
    attacker = dst if outbound else src
    flow = record.get("flow") or {}
    # Source addresses are easy to forge until both sides have exchanged packets.
    real = record.get("proto") == "TCP" and flow.get("pkts_toserver", 0) >= 2 and flow.get("pkts_toclient", 0) >= 1
    # This server answering with something suspicious is worse than someone sending it.
    severities = {1: "high", 2: "medium"} if outbound else {1: "medium", 2: "low"}
    return [Event("suricata", "network", f"Network attack: {signature}", severities.get(level, "info"),
                  {1: 60, 2: 25}.get(level, 0) if real else 0, attacker, detail=detail, ts=ts)]


# --- Falco ---
_FALCO = {"emergency": "critical", "alert": "critical", "critical": "critical", "error": "high",
          "warning": "high", "notice": "medium"}


def parse_falco(line: str) -> list[Event]:
    try:
        record = json.loads(line)
        rule, severity = record["rule"], _FALCO.get(record["priority"].lower())
        fields = record.get("output_fields") or {}
    except (ValueError, KeyError, TypeError, AttributeError):
        return []
    if not severity:
        return []
    detail = {k: redact(v, 300) for k, v in {
        "command": fields.get("proc.cmdline"), "parent": fields.get("proc.pname"), "user": fields.get("user.name"),
        "file": fields.get("fd.name"), "container": fields.get("container.name"),
        "program": fields.get("proc.exepath"), "mitre": ",".join(t for t in record.get("tags", []) if t.startswith(("T1", "mitre")))}.items() if v}
    # one incident per container and rule, because a busy container can start dozens of programs
    box = fields.get("container.name")
    where = f"container {box}" if box and box not in ("host", "<NA>") else fields.get("proc.name")
    return [Event("falco", "runtime", f"Suspicious activity on the server: {redact(rule, 120)}", severity,
                  subject=f"{rule}|{where}"[:200], detail=detail)]


# --- CrowdSec ---
def parse_crowdsec(alerts: list, after_id: int) -> tuple[list[Event], int]:
    events, newest = [], after_id
    for alert in alerts or []:
        number = alert.get("id", 0)
        if number <= after_id:
            continue
        newest = max(newest, number)
        ip = clean_ip((alert.get("source") or {}).get("ip") or "")
        if not ip or alert.get("simulated"):
            continue
        scenario = redact(alert.get("scenario", "?"), 120)
        events.append(Event("crowdsec", "crowdsec", f"CrowdSec detected {scenario}", "low",
                            100 if alert.get("remediation") else 0, ip,
                            detail={"scenario": scenario, "events": alert.get("events_count")}))
    return events, newest
