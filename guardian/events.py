"""The one record type every sensor produces."""
from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")


def rank(severity: str) -> int:
    return SEVERITIES.index(severity)


@dataclass
class Event:
    source: str            # which sensor saw it: web, waf, ssh, suricata, falco, ...
    kind: str              # what it is: sqli, xss, bruteforce, malware, ...
    title: str
    severity: str = "low"
    score: int = 0         # counts toward blocking the IP; 0 never blocks
    ip: str | None = None
    subject: str = ""      # groups events that have no IP (a file, a rule, a service)
    detail: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.time)
    action: dict | None = None  # a response to offer the owner, see responder.py
    guess: str = ""        # the service, when this is one wrong password; see guessing.py

    @property
    def key(self) -> str:
        return f"ip:{ip_key(self.ip)}" if self.ip else f"host:{self.kind}:{self.subject}"


def clean_ip(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]").split("%")[0])
    except (ValueError, AttributeError):
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip)


def ip_key(ip: str) -> str:
    """IPv6 attackers own a whole /64, so treat it as one address."""
    addr = ipaddress.ip_address(ip)
    if addr.version == 6:
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return ip


_SECRET_PARAM = re.compile(
    r"(?i)\b([\w.-]{0,40}(?:passw(?:or)?d|pwd|token|secret|api_?key|auth|session|sid|jwt|code|otp|card|cvv|ssn)[\w.-]{0,20})"
    r"(\"?\s*(?:=|%3D|:)\s*\"?)([^&\s\"';,]{1,4000})")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[\w.~+/=-]{8,}")
_EMAIL = re.compile(r"[\w.+-]{1,64}(?:@|%40)[\w-]{1,63}(?:\.[\w-]{1,63})+")
_LONG_TOKEN = re.compile(r"\b(?:eyJ[\w-]{10,}\.[\w-]+\.[\w-]*|(?:sk|pk|ghp|gho|xox[bp])[-_][\w-]{12,}|AKIA[0-9A-Z]{16})")


def redact(text: str, limit: int = 600) -> str:
    """Strip visitors' credentials and email addresses before text is stored or sent anywhere."""
    text = _LONG_TOKEN.sub("[token]", str(text)[:limit * 4])
    text = _BEARER.sub(r"\1 [redacted]", text)
    text = _SECRET_PARAM.sub(r"\1\2[redacted]", text)
    text = _EMAIL.sub("[email]", text)
    text = "".join(c if c.isprintable() else " " for c in text)
    return text if len(text) <= limit else text[:limit] + "..."


def count(n: int, what: str) -> str:
    """1 file, 2 files"""
    return f"{n} {what}{'' if n == 1 else 's'}"
