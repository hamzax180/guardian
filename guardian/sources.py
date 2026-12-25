"""Follow log files, the systemd journal and CrowdSec, around the clock."""
from __future__ import annotations

import glob
import json
import logging
import os
import shutil
import subprocess
import threading
import time
from stat import S_ISREG
from typing import Callable

from . import parsers, service_logs
from .config import Config
from .containers import Docker
from .engine import Engine
from .events import Event
from .netwatch import DATABASE_PORTS, DatabaseWatch, database_of
from .store import Store

log = logging.getLogger("guardian.sources")
CATCH_UP_BYTES = 5_000_000
READ_BYTES = 4_000_000
MAX_LINE = 1_000_000


class Tail:
    """Follows one file through rotation and truncation, and remembers its place across restarts."""

    def __init__(self, path: str, parse: Callable[[str], list[Event]], store: Store, from_start: bool):
        self.path, self.parse, self.store = path, parse, store
        self.file = None
        self.inode = 0
        self.partial = b""
        self.saved = -1
        place = store.get(f"tail:{path}")
        self._open(place, from_start)

    def _open(self, place, from_start: bool) -> None:
        try:
            # O_NONBLOCK: a named pipe put in a log folder must not be able to hang the reader
            self.file = open(os.open(self.path, os.O_RDONLY | os.O_NONBLOCK), "rb")
        except OSError:
            self.file = None
            return
        stat = os.fstat(self.file.fileno())
        if not S_ISREG(stat.st_mode):
            self.file.close()
            self.file = None
            return
        self.inode, self.partial = stat.st_ino, b""
        if place and place[0] == stat.st_ino and place[1] <= stat.st_size:
            start = max(place[1], stat.st_size - CATCH_UP_BYTES)
        else:
            start = 0 if from_start or place else stat.st_size
            start = max(start, stat.st_size - CATCH_UP_BYTES)
        self.file.seek(start)

    def read(self) -> list[Event]:
        if self.file is None:
            self._open(None, True)
            if self.file is None:
                return []
        events: list[Event] = []
        data = self.file.read(READ_BYTES)
        if data:
            lines = (self.partial + data).split(b"\n")
            self.partial = lines.pop()[-MAX_LINE:]
            for raw in lines:
                if raw:
                    try:
                        events += self.parse(raw[:MAX_LINE].decode("utf-8", "replace"))
                    except Exception:
                        log.exception("could not parse a line from %s", self.path)
        else:
            self._check_rotation()
        self._save()
        return events

    def close(self) -> None:
        if self.file:
            self.file.close()
            self.file = None

    def _check_rotation(self) -> None:
        try:
            stat = os.stat(self.path)
        except OSError:
            return
        if stat.st_ino != self.inode or stat.st_size < self.file.tell():
            self.file.close()
            self._open(None, True)

    def _save(self) -> None:
        if self.file:
            place = self.file.tell() - len(self.partial)
            if place != self.saved:
                self.store.set(f"tail:{self.path}", [self.inode, place])
                self.saved = place


class Files:
    def __init__(self, cfg: Config, engine: Engine, store: Store, emit: Callable[[Event], None],
                 docker: Docker | None = None, databases: DatabaseWatch | None = None):
        self.store, self.emit, self.docker = store, emit, docker or Docker(False)
        self.databases = databases or DatabaseWatch(cfg, engine, emit)
        self.mail = service_logs.MailCounter()
        self.access = access = parsers.AccessLog()

        def firewall(line: str) -> list[Event]:  # without Guardian's own visits, see leaks.py
            return [] if access.self_check and access.self_check in line else parsers.parse_modsec(line)

        self.patterns = (
            [(p, access.parse) for p in cfg.access_logs] + [(p, firewall) for p in cfg.modsec_logs]
            + [(p, lambda line: parsers.parse_suricata(line, engine.is_own)) for p in cfg.suricata_logs]
            + [(p, parsers.parse_falco) for p in cfg.falco_logs]
            + [(p, self.mail.file_line) for p in cfg.service_logs] + [(p, service_logs.parse_app_login) for p in cfg.login_logs]
            + [(p, self.databases.reader(next((s for s in DATABASE_PORTS.values() if s.lower()[:5] in p.lower()), "MySQL"))) for p in cfg.database_logs])
        self.tails: dict[str, Tail] = {}
        self.discover(first=True)

    def discover(self, first: bool = False) -> None:
        wanted = [(path, parse, path) for pattern, parse in self.patterns for path in glob.glob(pattern)]
        for c in self.docker.running():
            service = database_of(c)
            if service and c.log_path:  # also without a public port: a hacked app would guess from inside
                wanted.append((c.log_path, self.databases.reader(service, service_logs.unwrap_docker), f"database container {c.name}"))
            elif c.is_front and c.log_path:
                wanted.append((c.log_path, self.access.parse_docker, f"container {c.name}"))
        for path, parse, label in wanted:
            if path not in self.tails:
                self.tails[path] = Tail(path, parse, self.store, from_start=not first)
                log.info("watching %s", label)
        for path in [p for p in self.tails if not os.path.exists(p)]:
            # a deleted log must be let go, or its disk space is never freed
            for event in self.tails[path].read():
                self.emit(event)
            self.tails.pop(path).close()
            self.store.run("DELETE FROM kv WHERE key=?", f"tail:{path}")

    def run(self, stop: threading.Event) -> None:
        next_discovery = time.monotonic() + 15
        while not stop.is_set():
            busy = False
            for tail in list(self.tails.values()):
                for event in tail.read():
                    busy = True
                    self.emit(event)
            if time.monotonic() > next_discovery:
                self.discover()
                next_discovery = time.monotonic() + 15
            if not busy:
                stop.wait(0.5)


def follow_ssh(emit: Callable[[Event], None], store: Store, stop: threading.Event) -> None:
    """Read sshd's own journal entries. _COMM is set by the kernel, so other programs cannot fake it."""
    _follow(emit, store, stop, ["_COMM=sshd", "+", "_COMM=sshd-session"], parsers.parse_sshd, "journal_cursor")


def follow_services(emit: Callable[[Event], None], store: Store, stop: threading.Event, mail: service_logs.MailCounter) -> None:
    """Mail and FTP servers. The unit name also comes from the system, not from the program."""
    match = [part for unit in service_logs.UNITS for part in ("+", f"_SYSTEMD_UNIT={unit}")][1:]
    _follow(emit, store, stop, match, mail.line, "journal_cursor_services")


def _follow(emit: Callable[[Event], None], store: Store, stop: threading.Event, match: list[str], parse, place: str) -> None:
    command = ["journalctl", "-f", "-o", "json", "--output-fields=MESSAGE"]
    cursor = store.get(place)
    command += [f"--after-cursor={cursor}"] if cursor else ["-n", "0"]
    command += match
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    threading.Thread(target=lambda: (stop.wait(), proc.kill()), daemon=True).start()  # reading would wait for the next line
    try:
        for line in proc.stdout:
            text = line.decode("utf-8", "replace")
            for event in parsers.parse_journal(text, parse):
                emit(event)
            try:
                store.set(place, json.loads(text)["__CURSOR"])
            except (ValueError, KeyError):
                pass
            if stop.is_set():
                return
        if stop.is_set():
            return
        if cursor and proc.wait(timeout=5):
            store.set(place, None)  # the journal was cleared; start fresh next time
        raise RuntimeError("journalctl stopped")
    finally:
        proc.kill()
        proc.wait()


def poll_crowdsec(emit: Callable[[Event], None], store: Store, stop: threading.Event) -> None:
    while not stop.is_set():
        if shutil.which("cscli"):
            proc = subprocess.run(["cscli", "alerts", "list", "-o", "json", "--limit", "100"],
                                  capture_output=True, text=True, timeout=60)
            if proc.returncode == 0:
                seen = store.get("crowdsec_last")
                alerts = json.loads(proc.stdout or "null") or []
                events, newest = parsers.parse_crowdsec(alerts, seen or 0)
                store.set("crowdsec_last", newest)
                if seen is not None:  # first run: do not replay history
                    for event in events:
                        emit(event)
            else:
                log.warning("cscli failed: %s", proc.stderr.strip()[:200])
        stop.wait(15)
