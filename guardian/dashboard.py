"""A private web page. It listens on the server's own loopback address only, so it is reached through an SSH tunnel."""
from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qs, urlsplit

from . import learned, responder, team as defenders
from .config import Config
from .engine import Engine
from .events import SEVERITIES, clean_ip
from .firewall import FirewallError
from .store import Store

log = logging.getLogger("guardian.dashboard")
WEB = Path(__file__).parent / "web"
PAGES = {"/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"),
         **{f"/{name}.js": (f"{name}.js", "text/javascript") for name in ("app", "team", "shapes", "robot", "commander")}}
RANGES = {24: 3600, 168: 6 * 3600, 720: 86400}  # hours shown -> seconds per column


def token(cfg: Config) -> str:
    """The key in the dashboard link. Made once and readable by root only."""
    path = Path(cfg.state_dir) / "dashboard.token"
    try:
        found = path.read_text().strip()
        if len(found) >= 32:
            return found
        path.unlink()
    except FileNotFoundError:
        pass
    made = secrets.token_urlsafe(32)
    try:
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(made)
    except FileExistsError:  # the service and the command line asked at the same moment
        return path.read_text().strip()
    return made


def _level(severity: str) -> str:
    return "low" if severity == "info" else severity  # the page has four levels


def state(cfg: Config, store: Store, hours: int) -> dict:
    now, step = time.time(), RANGES[hours]
    since = now - hours * 3600
    offset = time.localtime(now).tm_gmtoff or 0  # columns start on local hours and days
    first = int((since + offset) // step * step - offset) + step

    def series(metric: str) -> list[list[float]]:
        sums = {first + n * step: 0.0 for n in range(int((now - first) // step) + 1)}
        for r in store.rows("SELECT bucket, value FROM traffic WHERE metric=? AND bucket>=?", metric, first):
            slot = int((r["bucket"] + offset) // step * step - offset)
            if slot in sums:
                sums[slot] += r["value"]
        return [[t, v] for t, v in sums.items()]

    incidents = store.rows("SELECT * FROM incidents WHERE last>? ORDER BY last DESC", since)
    blocks = store.active_blocks()
    blocked = {b["key"] for b in blocks}
    kinds: dict[str, int] = {}
    sources: dict[str, dict] = {}
    rank = SEVERITIES.index
    for r in incidents:
        kind = json.loads(r["kinds"])[0]
        kind = "bruteforce" if kind == "guess" else kind
        if r["ip"] and kind != "login":
            kinds[kind] = kinds.get(kind, 0) + r["count"]
            worst = {"what": r["title"], "severity": _level(r["severity"]), "id": r["id"]}
            entry = sources.setdefault(r["ip"], {"ip": r["ip"], "key": r["key"][3:], "count": 0, "blocked": r["key"][3:] in blocked, **worst})
            entry["count"] += r["count"]
            if rank(worst["severity"]) > rank(entry["severity"]):
                entry.update(worst)
    severe = {s: sum(_level(r["severity"]) == s for r in incidents) for s in ("critical", "high", "medium", "low")}

    def brief(r) -> dict:
        return {**{k: r[k] for k in ("id", "title", "ip", "count", "first", "last")}, "severity": _level(r["severity"]),
                "blocked": bool(r["ip"]) and r["key"][3:] in blocked, "got_in": json.loads(r["analysis"])["got_in"] if r["analysis"] else None}

    attackers = sorted(sources.values(), key=lambda s: -s["count"])
    return {
        "host": socket.gethostname(), "now": now, "hours": hours, "running": now - store.get("heartbeat", 0) < 60,
        "auto_block": cfg.auto_block, "lockdown_until": store.get("lockdown_until", 0), "lockdown_minutes": cfg.lockdown_minutes,
        "severity": severe, "attacks": series("attacks"), "visits": series("requests"),
        "kinds": sorted(kinds.items(), key=lambda i: -i[1]),
        "sources": attackers[:150], "source_total": len(attackers),
        "incidents": [brief(r) for r in incidents[:200]],
        "incident_total": len(incidents),
        "blocks": [{k: b[k] for k in ("key", "reason", "expires", "by")} for b in blocks[:200]], "blocked_total": len(blocks),
        "sensors": store.get("sensors", {}), "scans": store.get("scans"), "traps": store.get("trap_ports", []),
        "closed_ports": store.get("closed_ports", []), "exposed": store.get("exposed", []),
        "ai": store.get("ai_problem", "") or "ready", "ai_name": cfg.ai_name,
        "files": (store.get("filewatch") or {}).get("folders"), "auto_freeze": cfg.auto_freeze,
        "second_machine": (store.get("remote_problem") or "ok") if cfg.remote_log else None,
    }


def _offered(row) -> list[dict]:
    action = json.loads(row["action"]) if row["action"] else []
    return action if isinstance(action, list) else [action]


def incident(store: Store, engine: Engine, number: int) -> dict | None:
    r = store.row("SELECT * FROM incidents WHERE id=?", number)
    if not r:
        return None
    events = store.rows("SELECT * FROM events WHERE incident=? ORDER BY id DESC LIMIT 50", number)
    return {**{k: r[k] for k in ("id", "title", "ip", "count", "first", "last", "blocked")}, "severity": _level(r["severity"]),
            "analysis": json.loads(r["analysis"]) if r["analysis"] else None,
            "is_blocked_now": bool(r["ip"] and store.active_block(r["key"][3:])),
            "can_block": bool(r["ip"] and not engine.is_safe(r["ip"])),
            "muted": r["key"] in store.get("muted", []),
            "actions": [responder.describe(a) for a in _offered(r)],
            "events": [{"ts": e["ts"], "source": e["source"], "title": e["title"], "detail": json.loads(e["detail"])}
                       for e in events]}


def case(store: Store, r) -> dict:
    """Everything the team did in one case. What an action really does stays on the server."""
    trace = json.loads(r["trace"])
    result = trace.get("result")
    if result:
        result["actions"] = [{k: a.get(k) for k in ("id", "what", "why", "done")} for a in result["actions"]]
        if result["pattern"]:
            result["pattern"]["in_use"] = any(k["contains"] == result["pattern"]["contains"] for k in store.get("learned", []))
    about = store.row("SELECT ip FROM incidents WHERE id=?", r["incident"]) if r["incident"] else None
    return {**{k: r[k] for k in ("id", "kind", "title", "topic", "state", "created", "started", "finished", "incident")}, "ip": about and about["ip"],
            "opinion": json.loads(r["opinion"]) if r["opinion"] else None, **trace}


def team_state(cfg: Config, store: Store, team) -> dict:
    rows = store.rows("SELECT * FROM cases ORDER BY id DESC LIMIT 30")

    def brief(r) -> dict:
        trace = json.loads(r["trace"])
        result = trace.get("result") or {}
        return {**{k: r[k] for k in ("id", "kind", "title", "state", "created", "started", "finished", "incident")}, "found": trace.get("found"),
                "problem": trace.get("problem"), "verdict": result.get("verdict"), "got_in": result.get("got_in"),
                "opinion": json.loads(r["opinion"]) if r["opinion"] else None}

    shown = next((r for r in rows if r["state"] == "running"), None) or next((r for r in rows if r["state"] == "done"), None)
    return {
        "problem": team.problem(), "members": {k: {"name": n, "does": d} for k, (n, d) in defenders.MEMBERS.items()},
        "cases": [brief(r) for r in rows], "case": case(store, shown) if shown else None,
        "cases_today": team.cases_today(), "case_limit": cfg.ai_team_cases_per_day, "tokens": team.model.used_today(), "token_limit": cfg.ai_tokens_per_day,
        "next_hunt": store.get("hunt_at", time.time()) + cfg.ai_hunt_hours * 3600 if cfg.ai_hunt_hours else None,
        "hunts": [{"id": k, "title": title, "idea": idea} for k, (title, idea) in defenders.HUNTS.items()],
        "learned": store.get("learned", []), "may_block": cfg.ai_may_block}


def _team_act(store: Store, engine: Engine, team, wish: dict) -> str:
    kind, number = wish["do"], wish.get("case")
    if kind == "hunt":
        topic = wish.get("topic")
        if topic is not None and (not isinstance(topic, str) or topic not in defenders.HUNTS):
            raise ValueError("no such search")
        if team.problem():
            raise ValueError(f"The AI team is not available: {team.problem()}")
        return "The hunter starts in a moment." if defenders.ask_for_hunt(store, topic) else "The hunter is already searching."
    if kind == "forget":
        if type(wish.get("number")) is not int or not learned.forget(store, wish["number"]):
            raise ValueError("no such pattern")
        return "The pattern is no longer used."
    row = store.row("SELECT * FROM cases WHERE id=? AND state='done'", number) if type(number) is int else None
    result = json.loads(row["trace"]).get("result") if row else None
    if not row:
        raise ValueError("no such case")
    if kind == "opinion":
        if type(wish.get("right")) is not bool or not isinstance(wish.get("note", ""), str):
            raise ValueError("bad request")
        defenders.set_opinion(store, number, wish["right"], wish.get("note", ""))
        return "Thanks. The team will keep that in mind."
    if kind == "learn":
        pattern = (result or {}).get("pattern")
        if not pattern or not pattern["good"]:
            raise ValueError("there is no tested pattern")
        learned.add(store, pattern)
        return "Guardian recognises this attack from now on."
    trace = json.loads(row["trace"])
    chosen = next((a for a in (result or {}).get("actions", []) if a["id"] == wish.get("id")), None)
    if not chosen:
        raise ValueError("no such action")
    done = responder.perform(chosen["action"], engine)
    for a in trace["result"]["actions"]:
        if a["id"] == chosen["id"]:
            a["done"] = done
    store.run("UPDATE cases SET trace=? WHERE id=?", json.dumps(trace), number)
    return done


def act(store: Store, engine: Engine, cfg: Config, wish: dict, team=None) -> str:
    """Only these actions exist. Anything about a program or file comes from the stored incident, not from the browser."""
    kind = wish.get("do")
    if kind in ("block", "unblock"):
        ip = clean_ip(str(wish.get("ip", "")).split("/")[0])
        if not ip:
            raise ValueError("not an IP address")
        return responder.perform({"type": kind, "ip": ip}, engine)
    if kind in ("close_port", "open_port"):
        port = wish.get("port")
        if type(port) is not int or not 0 < port < 65536:
            raise ValueError("not a port")
        return responder.perform({"type": kind, "port": port}, engine)
    if kind == "lockdown":
        return responder.perform({"type": "lockdown", "minutes": cfg.lockdown_minutes}, engine)
    if kind == "unlock":
        return responder.perform({"type": "unlock"}, engine)
    if kind in ("offered", "mute"):
        number = wish.get("incident")
        row = store.row("SELECT * FROM incidents WHERE id=?", number) if type(number) is int else None
        if not row:
            raise ValueError("no such incident")
        if kind == "mute":
            return responder.perform({"type": "mute", "key": row["key"], "incident": row["id"]}, engine)
        offered, choice = _offered(row), wish.get("number")
        if type(choice) is not int or not 0 <= choice < len(offered):
            raise ValueError("no such action")
        return responder.perform(offered[choice], engine)
    if team and kind in ("hunt", "forget", "opinion", "learn", "recommended"):
        return _team_act(store, engine, team, wish)
    raise ValueError("unknown action")


class Dashboard:
    def __init__(self, cfg: Config, store: Store, engine: Engine, ask: Callable[[str, list, Callable], str] | None = None, team=None):
        self.cfg, self.store, self.engine, self.ask, self.team = cfg, store, engine, ask, team
        self.chat, self.looked = [], []  # what was said lately, and the look-ups for the question that is being answered
        self.asking = threading.Lock()  # one question at a time, so impatient clicks do not use up the AI limit

    def server(self, port: int) -> ThreadingHTTPServer:
        cfg, store, engine, key = self.cfg, self.store, self.engine, token(self.cfg)
        ask, asking, team, chat, looked = self.ask, self.asking, self.team, self.chat, self.looked

        class Handler(BaseHTTPRequestHandler):
            timeout = 20
            server_version, sys_version = "Guardian", ""

            def log_message(self, *args):
                pass

            def _reply(self, status: int, body: bytes, kind: str = "application/json") -> None:
                self.send_response(status)
                for name, value in {
                    "Content-Type": f"{kind}; charset=utf-8", "Content-Length": str(len(body)), "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                                               "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
                }.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            def _json(self, status: int, value) -> None:
                self._reply(status, json.dumps(value).encode())

            def _local_name(self) -> bool:
                """A website you visit could point its own name at 127.0.0.1; its name would show up here."""
                name = self.headers.get("Host", "").rsplit(":", 1)[0]
                return name in ("127.0.0.1", "localhost", "[::1]")

            def _allowed(self) -> bool:
                given = self.headers.get("Authorization", "")
                return hmac.compare_digest(given.encode(), f"Bearer {key}".encode())

            def do_GET(self):
                url = urlsplit(self.path)
                if not self._local_name():
                    return self._json(403, {"error": "wrong address"})
                if url.path in PAGES:
                    name, kind = PAGES[url.path]
                    return self._reply(200, (WEB / name).read_bytes(), kind)
                if not self._allowed():
                    return self._json(401, {"error": "Open the link that `sudo guardian dashboard` prints."})
                query = parse_qs(url.query)
                try:
                    if url.path == "/api/state":
                        hours = int(query.get("hours", ["24"])[0])
                        try:
                            found = state(cfg, store, hours if hours in RANGES else 24)
                            found["team"] = team_state(cfg, store, team) if team else None
                        except Exception:  # the page must be able to say that the fault is here, not in the connection
                            log.exception("the dashboard could not read the records")
                            return self._json(500, {"error": "Guardian could not read its own records."})
                        return self._json(200, found)
                    if url.path == "/api/team" and team:  # asked for more often while the team works
                        return self._json(200, team_state(cfg, store, team))
                    if url.path == "/api/asked":
                        return self._json(200, {"steps": looked[-12:]})
                    if url.path == "/api/case":
                        row = store.row("SELECT * FROM cases WHERE id=?", int(query["id"][0]))
                        return self._json(200 if row else 404, case(store, row) if row else {"error": "no such case"})
                    if url.path == "/api/incident":
                        found = incident(store, engine, int(query["id"][0]))
                        return self._json(200 if found else 404, found or {"error": "no such incident"})
                except (KeyError, ValueError, OverflowError):
                    return self._json(400, {"error": "bad request"})
                self._json(404, {"error": "not found"})

            def do_POST(self):
                if not self._local_name() or not self._allowed():
                    return self._json(401, {"error": "not allowed"})
                try:
                    size = int(self.headers.get("Content-Length", "0"))
                    if self.path not in ("/api/act", "/api/ask") or not 0 < size < 5000:
                        raise ValueError("bad request")
                    wish = json.loads(self.rfile.read(size))
                    if not isinstance(wish, dict):
                        raise ValueError("bad request")
                    if self.path == "/api/ask":
                        return self._answer(wish.get("question"))
                    result = act(store, engine, cfg, wish, team)
                except (ValueError, OverflowError) as exc:
                    return self._json(400, {"error": str(exc)[:200]})
                except (OSError, FirewallError) as exc:
                    return self._json(500, {"error": f"That did not work: {exc}"[:300]})
                log.warning("owner used the dashboard: %s: %s", wish.get("do"), result)
                self._json(200, {"result": result})

            def _answer(self, question) -> None:
                if not isinstance(question, str) or not question.strip() or not ask:
                    raise ValueError("bad request")
                if not asking.acquire(blocking=False):
                    return self._json(409, {"error": "The AI is still working on your last question."})
                try:
                    looked.clear()
                    before = chat[-1:]
                    answer = ask(question, chat, lambda tool, given, *_: looked.append(defenders.doing(tool, given)))
                    real = chat[-1:] != before  # otherwise it is only a message about a limit or a fault
                finally:
                    asking.release()
                self._json(200, {"answer": answer, "answered": real})

        server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        server.daemon_threads = True
        return server

    def run(self, stop: threading.Event) -> None:
        server = self.server(self.cfg.dashboard_port)
        server.timeout = 1
        try:
            while not stop.is_set():
                server.handle_request()
        finally:
            server.server_close()
