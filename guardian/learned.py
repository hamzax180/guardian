"""Patterns that Guardian learned from real attacks on this server.

The AI proposes one, code tests it on the traffic that is in the logs, and the owner approves it. A pattern is a few
pieces of plain text that must all be present. It is never a regular expression: those can be written so that they
hang the program that uses them.
"""
from __future__ import annotations

import glob
import os
import re
import time

from . import rules
from .config import Config
from .events import redact
from .parsers import AccessLog
from .store import Store

LOG_BYTES = 8_000_000
MOST = 50


def clean(name: str, contains: list) -> dict | None:
    """Only patterns that are specific enough to be worth testing."""
    parts = sorted({rules.normalize(str(c)).lower().strip()[:120] for c in contains})
    parts = [p for p in parts if len(p) >= 5 and not p.isdigit()]
    if not 1 <= len(parts) <= 4 or sum(map(len, parts)) < 8:
        return None
    return {"name": redact(name, 80).strip() or "unnamed", "contains": parts}


class _Reader(AccessLog):
    """The real log reader, but it only collects who asked for what."""

    def __init__(self):
        super().__init__()
        self.seen: list[tuple] = []

    def visit(self, ip, ts, method, target, status, agent, referer, request):
        self.seen.append((ip, target[:2000], agent[:300], status, method, ts))
        return []


def requests_in_logs(cfg: Config, docker) -> list[tuple]:
    """(address, target, program, status, method, time) of every visit that is still in the logs."""
    reader = _Reader()
    sources = [(p, reader.parse) for pattern in cfg.access_logs for p in glob.glob(pattern)]
    sources += [(c.log_path, reader.parse_docker) for c in docker.running() if c.is_front and c.log_path]
    for path, parse in sources[:50]:
        try:
            with open(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as f:
                f.seek(max(0, os.fstat(f.fileno()).st_size - LOG_BYTES))
                for line in f:
                    parse(line.decode("utf-8", "replace").rstrip("\n"))
        except OSError:
            continue
    return reader.seen


def test(cfg: Config, store: Store, docker, rule: dict) -> dict:
    """What would this pattern have caught, and would it have hit an innocent visitor?"""
    attackers = {r["ip"] for r in store.rows("SELECT DISTINCT i.ip FROM incidents i JOIN events e ON e.incident=i.id "
                                             "WHERE e.score>0 AND i.ip IS NOT NULL AND i.last>?", time.time() - 30 * 86400)}
    seen = requests_in_logs(cfg, docker)
    hits = [s[0] for s in seen if (text := rules.searchable(s[1], s[2])) and all(c in text for c in rule["contains"])]
    return {"requests": len(seen), "visitors": len({s[0] for s in seen}), "matched": len(hits),
            "attackers": len(set(hits) & attackers), "innocent": len(set(hits) - attackers)}


_ODD = re.compile(r"['\"<>{}|\\^`$;]|\.\./|%00|\\x|/\.|\(\S*\)|\b(?:cmd|exec|eval|select|passwd|shell|upload|config|debug|admin)\b", re.I)


def unflagged(cfg: Config, docker) -> list[dict]:
    """Requests that look unusual although no rule matched, the strangest first."""
    found: dict[str, dict] = {}
    for ip, target, agent, status, method, ts in requests_in_logs(cfg, docker):
        text = rules.normalize(target)
        points = 2 * len(set(_ODD.findall(text))) + 3 * (status >= 500) + (len(target) > 300) + (method not in ("GET", "POST", "HEAD"))
        if points < 2 or rules.inspect(target, agent):
            continue
        shape = re.sub(r"\d+", "0", text)[:120]
        row = found.setdefault(shape, {"request": redact(f"{method} {target}", 300), "times": 0, "from": set(), "answers": set(), "points": points,
                                       "last": time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))})
        row["times"] += 1
        row["from"].add(ip)
        row["answers"].add(status)
    rows = sorted(found.values(), key=lambda r: (-r["points"], r["times"]))[:40]
    return [{**{k: v for k, v in r.items() if k != "points"}, "from": sorted(r["from"])[:8], "answers": sorted(r["answers"])} for r in rows]


def good(result: dict) -> bool:
    return result["attackers"] > 0 and result["innocent"] == 0


def load(store: Store) -> None:
    """Make the stored patterns the ones that are used. Also called regularly, because the command line can change them."""
    rules.set_learned(store.get("learned", []))


def add(store: Store, rule: dict) -> int:
    known = store.get("learned", [])
    for old in known:
        if old["contains"] == rule["contains"]:
            return old["id"]
    number = max((k["id"] for k in known), default=0) + 1
    store.set("learned", (known + [{"id": number, "name": rule["name"], "contains": rule["contains"], "since": time.time()}])[-MOST:])
    load(store)
    return number


def forget(store: Store, number: int) -> bool:
    known = store.get("learned", [])
    kept = [k for k in known if k["id"] != number]
    store.set("learned", kept)
    load(store)
    return len(kept) < len(known)
