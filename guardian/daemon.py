"""The service: starts every watcher, restarts any that fail, and proves to systemd that it is alive."""
from __future__ import annotations

import logging
import os
import queue
import signal
import socket
import threading
import time

from . import __version__, hostwatch, learned, procwatch, sources, traps
from .analyst import Analyst
from .baseline import Baseline
from .config import Config
from .containers import Docker
from .dashboard import Dashboard
from .engine import Engine
from .events import Event
from .filewatch import FileWatch
from .firewall import Firewall, FirewallError
from .leaks import Leaks
from .link import Link
from .netwatch import DatabaseWatch, SlowConnections
from .notify import Commands, Dispatcher, Telegram
from .remote import Remote
from .store import Store
from .team import Team

log = logging.getLogger("guardian")
# taken out of the environment, so the tools Guardian starts do not talk to systemd in its name
NOTIFY_ADDRESS = os.environ.pop("NOTIFY_SOCKET", None)


def sd_notify(message: str) -> None:
    address = NOTIFY_ADDRESS
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect("\0" + address[1:] if address.startswith("@") else address)
            s.sendall(message.encode())


def status_text(cfg: Config, store: Store, analyst_problem: str | None = None) -> str:
    day = time.time() - 86400
    incidents = store.rows("SELECT severity, COUNT(*) n FROM incidents WHERE last>? GROUP BY severity", day)
    top = store.rows("SELECT ip, SUM(count) n FROM incidents WHERE last>? AND ip IS NOT NULL "
                     "GROUP BY ip ORDER BY n DESC LIMIT 5", day)
    counts = {r["severity"]: r["n"] for r in incidents}
    beat = time.time() - store.get("heartbeat", 0)
    lines = [f"Guardian {__version__} on {socket.gethostname()}: "
             + ("running" if beat < 60 else "NOT RUNNING"),
             "Last 24 hours: " + (", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low")
                                            if s in counts) or "no incidents"),
             f"Blocked right now: {len(store.active_blocks())}"]
    if store.get("lockdown_until", 0) > time.time():
        lines.append(f"LOCKDOWN for another {int(store.get('lockdown_until') - time.time()) // 60 + 1} minutes")
    for name, label in (("closed_ports", "Closed ports"), ("exposed", "Databases open to the internet, ports")):
        if store.get(name):
            lines.append(f"{label}: {', '.join(map(str, store.get(name)))}")
    if top:
        lines.append("Most active: " + ", ".join(f"{r['ip']} ({r['n']})" for r in top))
    lines += [f"Sensor {name}: {state}" for name, state in store.get("sensors", {}).items()]
    scans = store.get("scans")
    if scans:
        lines += [f"Scan, {name}: {result}" for name, result in scans["results"].items()]
    problem = store.get("ai_problem", "") if analyst_problem is None else analyst_problem
    calls = [t for t in store.get("ai_calls", []) if t > day]
    lines.append(f"AI analyst: {problem or cfg.ai_name + ' is ready'}, {len(calls)}/{cfg.ai_max_per_day} calls used today")
    if cfg.ai_team and not problem:
        cases = store.row("SELECT COUNT(*) n, SUM(state IN ('queued','running')) busy FROM cases WHERE created>?", day)
        lines.append(f"AI team: {cases['n']} cases in 24 hours" + (", working on one now" if cases["busy"] else ""))
    if cfg.remote_log:
        lines.append(f"Second machine: {store.get('remote_problem') or 'has a copy of everything'}")
    if cfg.site_token:
        lines.append(f"Website: {store.get('site_problem') or 'connected to ' + cfg.site_url}")
    if not (cfg.telegram_token and cfg.telegram_chat):
        lines.append("Telegram: not set up")
    if not cfg.auto_block:
        lines.append("Automatic blocking is OFF")
    return "\n".join(lines)


class Daemon:
    def __init__(self, cfg: Config, block_private: bool = False):
        self.cfg = cfg
        self.store = Store(cfg.db_path)
        self.engine = Engine(cfg, self.store, Firewall(), block_private)
        self.docker = Docker(cfg.docker)
        self.analyst = Analyst(cfg, self.store, self.docker)
        self.team = Team(cfg, self.store, self.engine, self.analyst.model, self.docker)
        self.telegram = Telegram(cfg)
        self.queue: queue.Queue[Event] = queue.Queue(maxsize=20000)
        self.stop = threading.Event()

    def emit(self, event: Event) -> None:
        """Waits when the engine is busy, so a flood slows reading down and loses nothing on disk."""
        while not self.stop.is_set():
            try:
                self.queue.put(event, timeout=1)
                return
            except queue.Full:
                continue

    def _supervise(self, name: str, target, *args) -> None:
        def loop():
            delay = 5
            while not self.stop.is_set():
                began = time.monotonic()
                try:
                    target(*args)
                except ConnectionError as exc:
                    log.warning("%s: %s", name, exc)
                except Exception:
                    log.exception("%s stopped and will restart", name)
                delay = 5 if time.monotonic() - began > 300 else min(delay * 2, 300)
                self.stop.wait(delay)
        threading.Thread(target=loop, name=name, daemon=True).start()

    def _housekeeping(self) -> None:
        while not self.stop.is_set():
            now = time.localtime()
            today = time.strftime("%Y-%m-%d", now)
            if self.store.lost():  # should not happen, see leave_alone in filewatch.py
                log.critical("another program deleted the database journal; restarting, so that nothing more is lost")
                os._exit(1)  # without closing the database, which would write the old journal over it
            self.store.set("ai_problem", self.analyst.problem)
            learned.load(self.store)  # the command line may have changed them
            if not self.engine.firewall.ready():
                # someone ran `nft flush ruleset`, or another firewall tool reloaded
                log.warning("the firewall table was missing; restoring it")
                self.engine.start()
            if now.tm_hour == self.cfg.daily_report_hour and self.store.get("report_day") != today:
                self.store.prune(self.cfg.keep_days)
                if self.telegram.enabled:  # if this fails, the report is tried again
                    self.telegram.send("🟢 Daily report\n" + status_text(self.cfg, self.store, self.analyst.problem))
                self.store.set("report_day", today)
            self.stop.wait(30)

    def run(self) -> int:
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: self.stop.set())
        try:
            self.engine.start()
        except FirewallError as exc:
            log.critical("cannot set up the firewall, so nothing could be blocked: %s", exc)
            return 1
        cfg, store = self.cfg, self.store
        learned.load(store)
        databases = DatabaseWatch(cfg, self.engine, self.emit)
        files = sources.Files(cfg, self.engine, store, self.emit, self.docker, databases)
        leaks = Leaks(cfg, store, self.emit, self.docker, files.access)
        self._supervise("log files", files.run, self.stop)
        if cfg.journal_ssh:
            self._supervise("ssh", sources.follow_ssh, self.emit, store, self.stop)
            self._supervise("mail and FTP", sources.follow_services, self.emit, store, self.stop, files.mail)
        if cfg.crowdsec:
            self._supervise("crowdsec", sources.poll_crowdsec, self.emit, store, self.stop)
        self._supervise("host checks", hostwatch.watch_host, cfg, store, self.emit, self.docker, self.stop)
        self._supervise("daily scans", hostwatch.daily_scans, cfg, store, self.emit, self.stop, {"leaked secrets": leaks.scan})
        self._supervise("hourly checks", hostwatch.hourly, cfg, store, self.emit, self.stop)
        self._supervise("leaks", leaks.run, self.stop)
        self._supervise("databases", databases.run, self.stop)
        self._supervise("connections", SlowConnections(cfg, self.engine, self.emit, self.docker).run, self.stop)
        store.set("filewatch", None)
        if cfg.protect_folders or cfg.web_roots:
            self._supervise("file watcher", FileWatch(cfg, self.engine, self.emit, self.docker).run, self.stop)
        store.set("remote_problem", "")
        if cfg.remote_log or cfg.heartbeat_url:
            self._supervise("second machine", Remote(cfg, store).run, self.stop)
        store.set("site_problem", "")
        if cfg.site_url and cfg.site_token:
            self._supervise("website", Link(cfg, self.engine).run, self.stop)
        store.set("scanning", False)
        store.set("trap_ports", [])
        if cfg.trap_ports:
            self._supervise("traps", traps.watch_ports, cfg, store, self.emit, self.stop)
        if cfg.decoy_files:
            self._supervise("decoy files", traps.watch_decoys, cfg, store, self.emit, self.stop)
        if cfg.watch_programs:
            self._supervise("programs", procwatch.Watcher(cfg, self.engine, self.emit, self.docker).run, self.stop)
        if cfg.learn_traffic:
            self._supervise("traffic", Baseline(cfg, store, self.emit, lambda: {**files.access.take_totals(), "mails": files.mail.take()}).run, self.stop)
        if cfg.dashboard_port:
            self._supervise("dashboard", Dashboard(cfg, store, self.engine, self.analyst.question, self.team).run, self.stop)
        self._supervise("alerts", Dispatcher(cfg, store, self.engine, self.analyst, self.telegram, self.team).run, self.stop)
        self._supervise("AI team", self.team.run, self.stop)
        self._supervise("housekeeping", self._housekeeping)
        if self.telegram.enabled:
            commands = Commands(self.telegram, store, self.engine,
                                lambda: status_text(cfg, store, self.analyst.problem), self.analyst.question)
            self._supervise("telegram", commands.run, self.stop)
        log.info("Guardian %s started; blocking is %s, AI is %s, Telegram is %s", __version__,
                 "on" if cfg.auto_block else "off", self.analyst.problem or f"{cfg.ai_name}, ready",
                 "on" if self.telegram.enabled else "not set up")
        sd_notify("READY=1")
        beat = 0.0
        while not self.stop.is_set():
            if time.monotonic() - beat > 10:
                # sent from the thread that processes events, so a stuck engine gets restarted
                beat = time.monotonic()
                store.set("heartbeat", time.time())
                sd_notify("WATCHDOG=1")
            try:
                event = self.queue.get(timeout=1)
            except queue.Empty:
                continue
            try:
                self.engine.process(event)
            except Exception:
                log.exception("could not process an event from %s", event.source)
        sd_notify("STOPPING=1")
        log.info("stopped; existing blocks stay in place until they expire")
        return 0
