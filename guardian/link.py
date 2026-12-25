"""Shows this server on the website where its owner sees all servers together.

This server always calls the website, never the other way round, so no port is opened for it. The website is not trusted
with much: it can ask for the four things in WISHES, only if site_actions is on here, and everything it asks is checked
again by this server's own rules. It can never run a command or change a setting. If it is down, nothing here changes.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import secrets
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

from . import __version__, responder
from .config import Config
from .engine import Engine
from .events import clean_ip, redact
from .firewall import FirewallError

log = logging.getLogger("guardian.website")
WISHES = ("block", "unblock", "lockdown", "unlock")
WORTH_SENDING = ("medium", "high", "critical")
BATCH = 50
AGAIN = 3600  # incidents are looked at this long after their last event, because the AI's answer comes later


class SiteError(Exception):
    def __init__(self, text: str, status: int = 0):
        super().__init__(text)
        self.status = status


def _call(site: str, path: str, body: dict, token: str = "") -> dict:
    part = urlsplit(site)
    try:
        if part.scheme == "https":
            connection = http.client.HTTPSConnection(part.hostname, part.port or 443, timeout=20, context=ssl.create_default_context())
        else:  # only for trying it at home; the key must never cross the internet unencrypted
            address = socket.gethostbyname(part.hostname or "")
            if part.scheme != "http" or not ipaddress.ip_address(address).is_private:
                raise SiteError("The website's address must start with https://")
            connection = http.client.HTTPConnection(address, part.port or 80, timeout=20)
        try:
            connection.request("POST", path, json.dumps(body), {"Host": part.netloc, "Content-Type": "application/json", "User-Agent": "guardian-security",
                                                                **({"Authorization": f"Bearer {token}"} if token else {})})
            answer = connection.getresponse()  # a redirect is not followed, so the key goes nowhere else
            text = answer.read(100_000)
        finally:
            connection.close()
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise SiteError(f"The website does not answer: {exc}") from exc
    try:
        found = json.loads(text)
    except ValueError:
        found = None
    if answer.status != 200 or not isinstance(found, dict):
        said = found.get("error") if isinstance(found, dict) else None
        raise SiteError(redact(said, 200) if isinstance(said, str) else f"The website answered with error {answer.status}.", answer.status)
    return found


def _one_address(value) -> str | None:
    """One address, or the /64 that counts as one with IPv6. Never a wider range: that could shut out half the internet."""
    try:
        net = ipaddress.ip_network(value, strict=False) if isinstance(value, str) else None
    except ValueError:
        return None
    return clean_ip(str(net[0])) if net and (net.num_addresses == 1 or (net.version, net.prefixlen) == (6, 64)) else None


def join(site: str, code: str, may_act: bool) -> tuple[str, str]:
    token = secrets.token_urlsafe(48)  # made here, and only this server ever has it
    found = _call(site, "/api/v1/join", {"code": code, "token": token, "host": socket.gethostname(), "version": __version__, "may_act": may_act})
    return redact(str(found.get("name", "this server")), 60), token


def leave(cfg: Config) -> None:
    _call(cfg.site_url, "/api/v1/leave", {}, cfg.site_token)


class Link:
    def __init__(self, cfg: Config, engine: Engine):
        self.cfg, self.engine, self.store = cfg, engine, engine.store
        self.sent: dict[int, tuple] = {}  # incident -> what the website knows about it
        self.done: dict[int, dict] = {}  # answers the website has not confirmed yet
        self.obeyed: dict[int, float] = {}

    def summary(self) -> dict:
        store, now = self.store, time.time()

        def total(metric: str) -> int:
            return int(store.row("SELECT COALESCE(SUM(value),0) n FROM traffic WHERE metric=? AND bucket>?", metric, now - 86400)["n"])

        blocks = store.active_blocks()
        return {"host": socket.gethostname(), "version": __version__, "may_act": self.cfg.site_actions, "auto_block": self.cfg.auto_block,
                "attacks": total("attacks"), "visits": total("requests"), "blocked": len(blocks),
                "lockdown_until": store.get("lockdown_until", 0), "lockdown_minutes": self.cfg.lockdown_minutes,
                "guards": store.get("sensors", {}), "exposed": store.get("exposed", []),
                "blocks": [{"address": b["key"], "until": b["expires"], "why": redact(b["reason"], 200)} for b in blocks[:50]]}

    def news(self) -> list[tuple[int, tuple, dict]]:
        """Incidents that changed since the website last heard about them."""
        since = self.store.get("site_last", time.time() - 7 * 86400)
        found = []
        for r in self.store.rows(f"SELECT * FROM incidents WHERE last>? AND severity IN ({','.join('?' * len(WORTH_SENDING))}) ORDER BY last", since - AGAIN, *WORTH_SENDING):
            state = (r["count"], r["severity"], r["blocked"], bool(r["analysis"]))
            if self.sent.get(r["id"]) == state:
                continue
            analysis = json.loads(r["analysis"]) if r["analysis"] else {}
            found.append((r["id"], state, {
                "number": r["id"], "title": redact(r["title"], 300), "severity": r["severity"], "address": r["key"][3:] if r["ip"] else "", "count": r["count"],
                "first": r["first"], "last": r["last"], "blocked": bool(r["blocked"]), "got_in": analysis.get("got_in", ""), "summary": redact(analysis.get("summary", ""), 2000)}))
            if len(found) == BATCH:
                break
        return found

    def obey(self, wish) -> None:
        number, kind = (wish.get("id"), wish.get("do")) if isinstance(wish, dict) else (None, None)
        if type(number) is not int or number in self.obeyed:
            return
        self.obeyed[number] = time.time()
        try:
            worked, result = self._perform(kind, wish)
        except (OSError, FirewallError) as exc:
            worked, result = False, f"That did not work: {exc}"
        log.warning("the website asked for %s: %s", str(kind)[:20], result)
        self.done[number] = {"id": number, "worked": worked, "result": result[:400]}

    def _perform(self, kind, wish: dict) -> tuple[bool, str]:
        if not self.cfg.site_actions:
            return False, "This server does not take requests from the website."
        if kind not in WISHES:
            return False, "This server does not know that request."
        if kind == "lockdown":
            return True, responder.perform({"type": kind, "minutes": self.cfg.lockdown_minutes}, self.engine)
        if kind == "unlock":
            return True, responder.perform({"type": kind}, self.engine)
        ip = _one_address(wish.get("address"))
        if not ip:
            return False, "That is not an internet address."
        if kind == "block" and self.engine.is_safe(ip):
            return False, f"{ip} was not blocked: it is on this server's never-block list."
        result = responder.perform({"type": kind, "ip": ip}, self.engine)
        return "was not blocked" not in result, result

    def sync(self) -> int:
        """One call. Returns how many seconds to wait before the next."""
        news, done = self.news(), list(self.done.values())
        answer = _call(self.cfg.site_url, "/api/v1/sync", {**self.summary(), "incidents": [n[2] for n in news], "done": done}, self.cfg.site_token)
        for number, state, r in news:
            self.sent[number] = state
        if news:
            self.store.set("site_last", max(n[2]["last"] for n in news))
        if len(self.sent) > 20000:
            self.sent.clear()
        for d in done:
            self.done.pop(d["id"], None)
        self.obeyed = {k: v for k, v in self.obeyed.items() if v > time.time() - 86400}
        wishes = answer.get("commands")
        for wish in wishes[:10] if isinstance(wishes, list) else []:
            self.obey(wish)
        wait = answer.get("wait")
        # answers and the rest of a long list go out right away
        return 1 if self.done or len(news) == BATCH else min(300, max(5, wait)) if type(wait) is int else 30

    def run(self, stop: threading.Event) -> None:
        problem, wait = "", 30
        while not stop.is_set():
            try:
                wait, now = self.sync(), ""
            except SiteError as exc:
                now = str(exc)
                wait = 900 if exc.status in (401, 402) else min(300, max(30, wait * 2))
            if now != problem:
                log.warning("website: %s", now) if now else log.info("the website is reachable again")
                problem = now
                self.store.set("site_problem", now[:200])
            stop.wait(wait)
