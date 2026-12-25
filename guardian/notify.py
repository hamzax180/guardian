"""Telegram messages and buttons. Uses only outgoing connections, so no port is opened."""
from __future__ import annotations

import json
import logging
import os
import socket
import threading
import time
import urllib.error
import urllib.request

from . import responder
from .config import Config
from .analyst import lengthen
from .engine import Engine
from .events import clean_ip
from .firewall import FirewallError
from .store import Store

log = logging.getLogger("guardian.notify")
ICONS = {"info": "ℹ️", "low": "🔵", "medium": "🟡", "high": "🟠", "critical": "🔴"}
GOT_IN = {"no": "No", "unlikely": "Unlikely", "possible": "Possibly - please check", "likely": "Likely - act now"}


def defang(text: str) -> str:
    """Keep attackers' links from being tappable."""
    return text.replace("://", "[:]//")


class Telegram:
    def __init__(self, cfg: Config, api: str = ""):
        # TELEGRAM_API_URL is for people who run their own Bot API server, and for tests
        self.cfg, self.api = cfg, api or os.environ.get("TELEGRAM_API_URL", "https://api.telegram.org")
        self.enabled = bool(cfg.telegram_token and cfg.telegram_chat)

    def call(self, method: str, params: dict, wait: int = 20):
        request = urllib.request.Request(f"{self.api}/bot{self.cfg.telegram_token}/{method}",
                                         json.dumps(params).encode(), {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=wait) as response:
                return json.load(response)["result"]
        except urllib.error.HTTPError as exc:
            detail = exc.read(300).decode("utf-8", "replace")
            raise ConnectionError(f"Telegram refused {method}: {exc.code} {detail}") from None
        except (OSError, ValueError, KeyError) as exc:
            # never include the URL: it contains the bot token
            raise ConnectionError(f"Telegram {method} failed: {type(exc).__name__}") from None

    def send(self, text: str, buttons: list[tuple[str, str]] = ()) -> None:
        params = {"chat_id": self.cfg.telegram_chat, "text": defang(text)[:4000],
                  "link_preview_options": {"is_disabled": True}}
        if buttons:
            params["reply_markup"] = {"inline_keyboard": [[{"text": t, "callback_data": d} for t, d in buttons]]}
        self.call("sendMessage", params)


FACTS = ("path", "malware", "program", "container", "remote", "port", "service", "stopped", "parent", "logged_in",
         "in_10_minutes", "normal_for_this_time", "attacked_just_before", "timeline", "note")


def facts(detail: dict) -> list[str]:
    """The few details that matter most, for when there is no AI to explain them."""
    lines = []
    for name in FACTS:
        value = detail.get(name)
        if not value:
            continue
        label = name.replace("_", " ").capitalize()
        if name == "timeline":
            lines += [f"{label}:", *(f"  {step}" for step in value)]
        else:
            lines.append(f"{label}: {', '.join(value) if isinstance(value, list) else value}"[:300])
    return lines


def case_text(case, incident) -> str:
    """The follow-up to an alert, once the AI team is done with it."""
    trace = json.loads(case["trace"])
    result = trace.get("result")
    if not result or trace.get("problem"):
        return (f"🧠 The AI team could not finish incident {case['incident']}: {trace.get('problem') or 'no answer'}.\n"
                f"Details: sudo guardian show {case['incident']}")
    lines = [f"🧠 The AI team looked into incident {case['incident']}: {incident['title'] if incident else case['title']}", "",
             result["summary"], f"Did they get in? {GOT_IN[result['got_in']]}", f"How sure: {result['sure']}"]
    if result["verdict"] == "false_alarm":
        lines.append("This may be a false alarm.")
    if trace.get("bait"):
        lines.append("The attacker left text to trick the AI. The team was told not to trust it.")
    if result["timeline"]:
        lines += ["", "What happened:", *(f"  {t['when']} {t['what']}" for t in result["timeline"])]
    if result["next_steps"]:
        lines += ["", *(f"{n}. {step}" for n, step in enumerate(result["next_steps"], 1))]
    if trace.get("blocked"):
        lines += ["", f"The team blocked for one day: {', '.join(trace['blocked'])}"]
    if trace.get("missing"):
        lines.append(f"No report from: {', '.join(trace['missing'])}")
    return "\n".join([*lines, "", f"Everything they checked: sudo guardian case {case['id']}"])


def incident_text(incident, analysis: dict | None, detail: dict | None = None, team: bool = False) -> str:
    kinds = json.loads(incident["kinds"])
    lines = [f"{ICONS[incident['severity']]} {incident['severity'].upper()}: {incident['title']}",
             f"Server: {socket.gethostname()}"]
    if incident["ip"]:
        lines.append(f"From: {incident['ip']}" + (" (blocked)" if incident["blocked"] else ""))
    lines.append(f"Events: {incident['count']}" + (f" ({', '.join(kinds)})" if len(kinds) > 1 else ""))
    lines += facts(detail or {})
    if analysis:
        lines += ["", analysis["summary"], f"Did they get in? {GOT_IN[analysis['got_in']]}"]
        if analysis["verdict"] == "false_alarm":
            lines.append("This may be a false alarm.")
        lines += [f"{n}. {step}" for n, step in enumerate(analysis["next_steps"], 1)]
    if team:
        lines += ["", "🧠 The AI team is looking into it now. Its answer follows in a few minutes."]
    lines += ["", f"Details: sudo guardian show {incident['id']}"]
    return "\n".join(lines)


class Dispatcher:
    """Analyses and sends incidents that are due."""

    def __init__(self, cfg: Config, store: Store, engine: Engine, analyst, telegram: Telegram, team=None):
        self.cfg, self.store, self.engine, self.analyst, self.telegram, self.team = cfg, store, engine, analyst, telegram, team
        self.follow_up_at = 0.0

    def _room_to_send(self, severity: str) -> bool:
        now = time.time()
        sent = [t for t in self.store.get("sent", []) if t > now - 3600]
        # critical alerts get extra room, but not endless room
        limit = self.cfg.notify_max_per_hour * (3 if severity == "critical" else 1)
        if len(sent) >= limit:
            return False
        self.store.set("sent", (sent + [now])[-1000:])
        return True

    def _buttons(self, incident) -> list[tuple[str, str]]:
        actions = []
        if incident["action"]:
            offered = json.loads(incident["action"])
            actions += offered if isinstance(offered, list) else [offered]
        if incident["ip"] and not self.engine.is_safe(incident["ip"]):
            if self.store.active_block(incident["key"][3:]):
                actions.append({"type": "unblock", "ip": incident["ip"]})
            actions.append({"type": "block", "ip": incident["ip"], "seconds": responder.MONTH})
        if not incident["ip"]:
            actions.append({"type": "mute", "key": incident["key"], "incident": incident["id"]})
        return [(responder.describe(a), f"do:{self.store.ask(incident['id'], a)}") for a in actions]

    def handle(self, incident) -> None:
        with_team = bool(self.team and self.team.wants(incident))
        analysis = json.loads(incident["analysis"]) if incident["analysis"] else self.analyst.analyse(incident, quick=with_team)
        incident = self.store.row("SELECT * FROM incidents WHERE id=?", incident["id"])
        if analysis:
            lengthen(self.engine, incident, analysis)
        with_team = with_team or bool(self.team and self.team.wants(incident))  # the first look can find that it is worse
        if with_team:  # it works beside this, so the alert goes out now
            self.team.call(incident)
        elif self.team:
            case = self.store.row("SELECT state FROM cases WHERE incident=? ORDER BY id DESC LIMIT 1", incident["id"])
            with_team = bool(case and case["state"] in ("queued", "running"))
        log.warning("incident %d: %s: %s%s", incident["id"], incident["severity"], incident["title"],
                    f" from {incident['ip']}" if incident["ip"] else "")
        if self.telegram.enabled:
            if self._room_to_send(incident["severity"]):
                worst = self.store.row("SELECT detail FROM events WHERE incident=? ORDER BY severity=? DESC, id DESC LIMIT 1",
                                       incident["id"], incident["severity"])
                self.telegram.send(incident_text(incident, analysis, json.loads(worst["detail"]) if worst else None, with_team),
                                   self._buttons(incident))
            else:
                self.store.set("held_back", self.store.get("held_back", 0) + 1)
        self.store.run("UPDATE incidents SET due=NULL, analysis=COALESCE(analysis,?) WHERE id=?",
                       json.dumps(analysis) if analysis else None, incident["id"])

    def follow_up(self) -> None:
        """Tell the owner what the team found, with what it recommends as buttons."""
        if time.time() < self.follow_up_at:
            return
        for case in self.store.rows("SELECT * FROM cases WHERE told=0 AND state IN ('done','failed') ORDER BY id LIMIT 5"):
            incident = self.store.row("SELECT * FROM incidents WHERE id=?", case["incident"])
            if self.telegram.enabled and self._room_to_send(incident["severity"] if incident else "high"):
                actions = [a["action"] for a in (json.loads(case["trace"]).get("result") or {}).get("actions", [])]
                self.telegram.send(case_text(case, incident), [(responder.describe(a), f"do:{self.store.ask(case['incident'], a)}") for a in actions])
            self.store.run("UPDATE cases SET told=1 WHERE id=?", case["id"])

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                self.follow_up()
            except ConnectionError as exc:
                log.warning("%s; will retry in a minute", exc)
                self.follow_up_at = time.time() + 60  # new alerts do not wait for this
            due = self.store.rows("SELECT * FROM incidents WHERE due<=? ORDER BY "
                                  "severity='critical' DESC, due LIMIT 5", time.time())
            for incident in due:
                try:
                    self.handle(incident)
                except ConnectionError as exc:
                    log.warning("%s; will retry in a minute", exc)
                    self.store.run("UPDATE incidents SET due=? WHERE id=?", time.time() + 60, incident["id"])
            if not due:
                self._digest()
                stop.wait(2)

    def _digest(self) -> None:
        held = self.store.get("held_back", 0)
        if held and time.time() - self.store.get("digest_at", 0) > 3600:
            self.store.set("digest_at", time.time())
            try:
                self.telegram.send(f"🟡 {held} more incidents were recorded but not sent, to avoid flooding you.\n"
                                   "See them with: sudo guardian incidents")
                self.store.set("held_back", 0)
            except ConnectionError as exc:
                log.warning("%s", exc)


class Commands:
    """Button presses and commands, accepted from the owner's chat only."""
    HELP = ("/status - is everything running?\n/blocked - who is blocked now\n"
            "/block <ip> - block for 30 days\n/unblock <ip> - remove a block\n"
            "/lockdown - let nobody connect for a while\n/unlock - end the lockdown\n"
            "/closeport <n> - close a port to the outside\n/openport <n> - open it again\n"
            "/ask <question> - ask the AI about this server")

    def __init__(self, telegram: Telegram, store: Store, engine: Engine, status_text, question=None):
        self.telegram, self.store, self.engine, self.status_text = telegram, store, engine, status_text
        self.question, self.thinking = question, threading.Lock()

    def _ask(self, text: str) -> None:
        """Runs beside the command loop, because an answer can take a minute and buttons must keep working."""
        try:
            self.telegram.send(self.question(text))
        except ConnectionError as exc:
            log.warning("%s", exc)
        except Exception:
            log.exception("could not answer a question")
        finally:
            self.thinking.release()

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            updates = self.telegram.call("getUpdates", {
                "offset": self.store.get("telegram_offset", 0), "limit": 20, "timeout": 50,
                "allowed_updates": ["message", "callback_query"]}, wait=70)
            for update in updates:
                # saved first, so a message that breaks something is not replayed forever
                self.store.set("telegram_offset", update["update_id"] + 1)
                self.handle(update)

    def handle(self, update: dict) -> None:
        press = update.get("callback_query")
        message = (press or {}).get("message") or update.get("message") or {}
        if str((message.get("chat") or {}).get("id")) != str(self.telegram.cfg.telegram_chat):
            log.warning("ignored a Telegram message from an unknown chat")
            return
        if press:
            try:
                self.telegram.call("answerCallbackQuery", {"callback_query_id": press["id"]})
            except ConnectionError:
                pass
            reply, after = self._press(str(press.get("data", "")))
        else:
            reply, after = self._command(str(message.get("text", "")))
        if reply:
            buttons = [(responder.describe(after), f"do:{self.store.ask(None, after)}")] if after else ()
            self.telegram.send(reply, buttons)

    def _press(self, data: str) -> tuple[str, dict | None]:
        action = self.store.claim(data[3:], "approved") if data.startswith("do:") else None
        if action is None:
            return "That button was already used or has expired (they last 24 hours).", None
        try:
            result = responder.perform(action, self.engine)
        except (OSError, FirewallError) as exc:
            result, after = f"That did not work: {exc}", None
        else:
            after = responder.undo(action)
        self.store.run("UPDATE approvals SET result=? WHERE token=?", result, data[3:])
        log.warning("owner approved %s: %s", action["type"], result)
        return result, after

    def _command(self, text: str) -> tuple[str, dict | None]:
        command, _, argument = text.strip().partition(" ")
        command = command.split("@")[0]
        if command == "/status":
            return self.status_text(), None
        if command == "/blocked":
            blocks = self.store.active_blocks()
            rows = [f"{b['key']} - {b['reason']}" for b in blocks[:30]]
            return f"{len(blocks)} blocked\n" + "\n".join(rows), None
        if command == "/ask" and self.question:
            if not self.thinking.acquire(blocking=False):
                return "I am still working on your last question.", None
            threading.Thread(target=self._ask, args=(argument,), daemon=True).start()
            return ("Looking into it..." if argument.strip() else ""), None
        action = None
        if command in ("/block", "/unblock"):
            ip = clean_ip(argument)
            if not ip:
                return f"Send it like this: {command} 203.0.113.7", None
            action = {"type": command[1:], "ip": ip}
        elif command in ("/closeport", "/openport"):
            if not (argument.strip().isdecimal() and 0 < int(argument) < 65536):
                return f"Send it like this: {command} 27017", None
            action = {"type": "close_port" if command == "/closeport" else "open_port", "port": int(argument)}
        elif command == "/lockdown":
            action = {"type": "lockdown", "minutes": self.telegram.cfg.lockdown_minutes}
        elif command == "/unlock":
            action = {"type": "unlock"}
        if action:
            try:
                return responder.perform(action, self.engine), responder.undo(action)
            except FirewallError as exc:
                return f"That did not work: {exc}", None
        return self.HELP if command in ("/start", "/help") else "", None
