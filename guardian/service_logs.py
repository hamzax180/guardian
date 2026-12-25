"""Failed logins in the logs of mail servers, FTP servers, databases and your own app.

All of it contains text chosen by the attacker, so each pattern takes the address from the part of the line that the
server itself writes, never from a user name.
"""
from __future__ import annotations

import hashlib
import json
import re
import time

from .events import Event, clean_ip, redact

_IP = r"(?P<ip>[0-9a-fA-F.:]{3,45})"
# (service, pattern). Greedy .* in front of the address picks the last one on the line, after any user name.
_LOGIN_FAILED = [
    ("mail", re.compile(r"^(?:warning: )?(?:[\w.-]{1,255}|unknown)\[" + _IP + r"\]: SASL \S{1,20} authentication failed\b(?:.*sasl_username=(?P<user>.*))?")),
    ("mail", re.compile(r"^(?:imap|pop3|submission|managesieve)-login: .*\((?:auth failed|no auth attempts.*auth failed)[^)]*\).*?user=<(?P<user>[^>]*)>.*, rip=" + _IP + r", lip=")),
    ("mail", re.compile(r"^[^\[]*(?:\[\d+\] )?[^\[]*authenticator failed for [^\[\]]{0,255}(?:\(\[[^\]]*\]\) )?\[" + _IP + r"\](?::\d+)?: 535 Incorrect authentication data(?: \(set_id=(?P<user>.*)\))?$")),
    ("ftp", re.compile(r'^(?:.{24} )?\[pid \d+\] \[(?P<user>.*)\] FAIL LOGIN: Client "' + _IP + r'"$')),
    ("ftp", re.compile(r"^(?:.{0,120}?proftpd\[\d+\]:? )?\S+ \(\S{1,255}\[" + _IP + r"\]\)(?::| -) USER (?P<user>.*?)(?: \(Login failed\)|: no such user)")),
    ("ftp", re.compile(r"^(?:.{0,120}?pure-ftpd: )?\([^@\s]{0,64}@" + _IP + r"\) \[WARNING\] Authentication failed for user \[(?P<user>.*)\]$")),
]
_SYSLOG = re.compile(r"^(?:\w{3} +\d+ [\d:]{8}|\d{4}-\d\d-\d\d[T ][\d:.+-]{8,}\S*) (?:\S+ [\w./-]+(?:\[\d+\])?: )?")
_SENT = re.compile(r"^[0-9A-Za-z]{6,20}: to=<.*, relay=(?!local|virtual|dovecot|127\.)\S+, .*status=sent ")
UNITS = ["postfix@-.service", "postfix.service", "dovecot.service", "exim4.service", "vsftpd.service", "proftpd.service",
         "pure-ftpd.service"]


def parse_service(message: str, ts: float | None = None) -> list[Event]:
    for service, pattern in _LOGIN_FAILED:
        m = pattern.match(message)
        ip = m and clean_ip(m["ip"].removeprefix("::ffff:"))
        if ip:
            user = redact(m["user"] or "", 64)
            return [Event(service, "guess", f"Password guessing on the {service} server", "low", 0, ip, ts=ts or time.time(),
                          guess=service, detail={"user": user} if user else {})]
    return []


class MailCounter:
    """How many messages leave the server; a hacked mailbox or website sends thousands."""

    def __init__(self):
        self.sent = 0

    def take(self) -> int:
        sent, self.sent = self.sent, 0
        return sent

    def line(self, message: str, ts: float | None = None) -> list[Event]:
        if _SENT.match(message):
            self.sent += 1
            return []
        return parse_service(message, ts)

    def file_line(self, text: str) -> list[Event]:
        return parse_service(text) or parse_service(_SYSLOG.sub("", text, count=1))


# --- databases ---
_PG = re.compile(r'(?P<prefix>.{0,300}?)FATAL:\s+(?:password authentication failed for user|no pg_hba\.conf entry for host)[^"]*"(?P<user>.*?)"')
_PG_IP = re.compile(r"(?<![\w.@=])(?:host=|client=|h=)?(\d{1,3}(?:\.\d{1,3}){3})(?:\(\d+\)|:\d+)?(?![\w.@])")
_MY = re.compile(r"(?:Access denied for user|Access denied for )\s*'(?P<user>.*)'@'(?P<ip>[^'@]*)'(?: to database '.*')? \(using password: \w+\)")


def database_failure(service: str, text: str) -> tuple[str, str | None] | None:
    """(user, address or None) of a wrong database password. PostgreSQL does not log the address by default."""
    if service == "MongoDB":
        try:
            record = json.loads(text)
            if record.get("msg") not in ("Authentication failed", "Failed to authenticate") or record.get("c") != "ACCESS":
                return None
            attr = record["attr"]
            user = attr.get("principalName") or attr.get("user") or ""
            return redact(str(user), 64), clean_ip(str(attr.get("remote") or attr.get("client") or "").rsplit(":", 1)[0])
        except (ValueError, KeyError, TypeError, AttributeError):
            return None
    if service in ("MySQL", "MariaDB"):
        m = _MY.search(text)
        return (redact(m["user"], 64), clean_ip(m["ip"])) if m else None
    if service == "PostgreSQL":
        m = _PG.match(text)
        if not m:
            return None
        found = set(_PG_IP.findall(m["prefix"]))
        return redact(m["user"], 64), clean_ip(found.pop()) if len(found) == 1 else None
    return None


def unwrap_docker(line: str) -> str:
    try:
        text = json.loads(line)["log"]
        return text.rstrip("\n") if isinstance(text, str) else ""
    except (ValueError, KeyError, TypeError):
        return ""


# --- your own app ---
def mask(account: str) -> str:
    """Enough for the owner to recognise an account, without storing the address."""
    name, at, domain = account.partition("@")
    return (name[:2] + "***" + (at + domain[:2] + "***" if at else ""))[:40]


def parse_app_login(line: str) -> list[Event]:
    """{"user": "ali@example.com", "ip": "1.2.3.4", "ok": false, "role": "admin"}"""
    try:
        record = json.loads(line)
        user, ip, ok = str(record["user"])[:300], clean_ip(str(record["ip"])), record["ok"]
        role = str(record.get("role") or "").lower()[:30]
    except (ValueError, KeyError, TypeError, AttributeError):
        return []
    if not ip or not isinstance(ok, bool) or not user:
        return []
    account = hashlib.sha256(user.strip().lower().encode()).hexdigest()[:20]
    detail = {"user": redact(mask(user), 64)}
    if role:
        detail["role"] = redact(role, 30)
    if ok:
        return [Event("accounts", "account-login", f"Sign-in to account {detail['user']}", "info", 0, ip, subject=account, detail=detail)]
    return [Event("accounts", "guess", "Password guessing on your app", "low", 0, ip, subject=account, guess="app", detail=detail)]
