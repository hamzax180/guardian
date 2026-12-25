"""Watches connections: databases that strangers can reach, and visitors who hold connections open to exhaust the server."""
from __future__ import annotations

import logging
import re
import subprocess
import threading
import time
from collections import Counter, defaultdict, deque

from .config import Config
from .containers import Docker
from .engine import Engine
from .events import Event, clean_ip
from .service_logs import database_failure

log = logging.getLogger("guardian.network")
DATABASE_PORTS = {5432: "PostgreSQL", 3306: "MySQL", 27017: "MongoDB", 6379: "Redis", 1433: "SQL Server", 9200: "Elasticsearch",
                  5984: "CouchDB", 8086: "InfluxDB", 11211: "Memcached", 9042: "Cassandra"}
WEB_PORTS = {80, 443, 8000, 8080, 8443, 3000, 5000}
TRIES = 10                # wrong passwords or empty connections in 10 minutes
SLOW_PER_ADDRESS, SLOW_TOTAL, SLOW_SHARE = 30, 300, 5
DAY = 86400


class DatabaseWatch:
    """The kernel counts who connects to exposed databases and how much data they take (see firewall.py)."""

    def __init__(self, cfg: Config, engine: Engine, emit):
        self.cfg, self.engine, self.emit, self.store = cfg, engine, emit, engine.store
        self.failures: deque = deque(maxlen=5000)  # filled by the log reader: (time, service, user, address or None)
        self.taken: dict[str, deque] = defaultdict(lambda: deque(maxlen=400))
        self.last_bytes: dict[str, int] = {}
        self.told: dict[str, float] = {}

    def reader(self, service: str, unwrap=lambda line: line):
        """A line parser for one database's log. Decisions are made in check(), where the connections are known."""
        def parse(line: str) -> list[Event]:
            failure = database_failure(service, unwrap(line))
            if failure:
                self.failures.append((time.time(), service, *failure))
            return []
        return parse

    def _once(self, what: str, seconds: float) -> bool:
        if time.time() - self.told.get(what, 0) < seconds:
            return False
        self.told[what] = time.time()
        return True

    def check(self) -> None:
        ports = self.store.get("exposed", [])
        self.engine.firewall.watch_databases(ports)
        seen, out = self.engine.firewall.database_traffic() if ports else ({}, {})
        now = time.time()
        first: dict = self.store.get("database_visitors", {})
        new_faces = {ip: now for ip in {*seen, *out} if ip not in first}
        if new_faces:
            first = {k: v for k, v in {**first, **new_faces}.items() if v > now - 90 * DAY}
            self.store.set("database_visitors", dict(list(first.items())[-5000:]))
        failing = self._failures(seen, first, now)
        for ip, connections in seen.items():
            # many connections that never got an answer worth having: wrong passwords, also where no log shows them
            stranger = first.get(ip, now) > now - DAY
            if ip not in failing and stranger and connections >= 5 * TRIES and out.get(ip, 0) / connections < 600 and self._once(f"empty:{ip}", 3600):
                self.emit(Event("database", "db-guess", "Password guessing on a database that is open to the internet", "high", 100, ip,
                                detail={"connections_in_10_minutes": connections, "database_ports": ports}))
        for ip, total in out.items():
            self._copying(ip, total, first.get(ip, now), ports, now)

    def _failures(self, seen: dict[str, int], first: dict, now: float) -> set[str]:
        recent = [f for f in self.failures if f[0] > now - 600]
        by_address, unknown = Counter(), defaultdict(list)
        for _, service, user, ip in recent:
            # the address in a log line only counts if the kernel saw it connect, so nobody can be framed
            if ip and ip in seen:
                by_address[(service, ip)] += 1
            else:
                unknown[service].append(user)
        guilty = set()
        for (service, ip), n in by_address.items():
            if n >= TRIES:
                guilty.add(ip)
                self._guessing(service, ip, n)
        for service, users in unknown.items():
            if len(users) < TRIES:
                continue
            # no address in the log: whoever opened that many connections in the same minutes is the one
            suspects = [ip for ip, n in seen.items() if n >= TRIES and first.get(ip, now) > now - DAY]
            for ip in suspects:
                guilty.add(ip)
                self._guessing(service, ip, seen[ip])
            if not suspects and self._once(f"inside:{service}", 6 * 3600):
                self.emit(Event("database", "db-inside", f"Something on this server keeps using a wrong {service} password", "medium",
                                subject=service, detail={"wrong_passwords_in_10_minutes": len(users), "users": sorted(set(users))[:5],
                                "note": "Often an app with an old password. It can also be a hacked app looking for a way in."}))
        return guilty

    def _guessing(self, service: str, ip: str, tries: int) -> None:
        if self._once(f"guess:{service}:{ip}", 3600):
            self.emit(Event("database", "db-guess", f"Password guessing on {service}", "high", 100, ip,
                            detail={"service": service, "wrong_passwords_in_10_minutes": tries,
                                    "advice": "Close the database port to the internet: sudo guardian close-port N"}))

    def _copying(self, ip: str, total: int, first: float, ports: list[int], now: float) -> None:
        before = self.last_bytes.get(ip, 0)
        self.last_bytes[ip] = total
        if len(self.last_bytes) > 20000:
            self.last_bytes.clear()
        history = self.taken[ip]
        history.append((now, total - before if total >= before else total))
        amount = sum(n for at, n in history if at > now - 3600)
        stranger = first > now - DAY  # someone new gets less room than your own office or app
        if amount < self.cfg.database_copy_mb * (250_000 if stranger else 1_000_000) or not self._once(f"copy:{ip}", 6 * 3600):
            return
        self.emit(Event("database", "db-copy", f"A database is being copied to {ip}", "critical" if stranger else "high", 100 if stranger else 0, ip,
                        detail={"megabytes_in_1_hour": round(amount / 1e6), "database_ports": ports,
                                "first_seen": "less than a day ago" if stranger else "earlier; it may be your own office or app",
                                "note": "Addresses on the never-block list are not counted."}, action={"type": "block", "ip": ip}))

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            self.check()
            stop.wait(4)


_FIELD = re.compile(r"\b(bytes_sent|bytes_acked|bytes_received|lastsnd):(\d+)")


def read_connections(text: str) -> list[tuple[int, str, int, int, dict[str, int]]]:
    """(local port, remote address, remote port, bytes waiting to be sent, counters) from `ss -HOtni state established`."""
    found = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or not parts[1].isdigit():
            continue
        local, remote = parts[2].rpartition(":"), parts[3].rpartition(":")
        ip = clean_ip(remote[0])
        if ip and local[2].isdigit() and remote[2].isdigit():
            found.append((int(local[2]), ip, int(remote[2]), int(parts[1]), {k: int(v) for k, v in _FIELD.findall(line)}))
    return found


class SlowConnections:
    """Slowloris and its relatives: requests that never finish, or answers that are never read."""

    def __init__(self, cfg: Config, engine: Engine, emit, docker: Docker):
        self.engine, self.emit, self.docker = engine, emit, docker
        self.before: dict[tuple, tuple[int, int]] = {}
        self.told: dict[str, float] = {}

    @staticmethod
    def _ask(pid: int | None) -> list:
        command = ["ss", "-HOtni", "state", "established"]
        proc = subprocess.run((["nsenter", "-t", str(pid), "-n"] if pid else []) + command, capture_output=True, text=True, timeout=20)
        return read_connections(proc.stdout) if proc.returncode == 0 else []

    def check(self, listing: list | None = None) -> None:
        if listing is None:
            listing = [("server", c) for c in self._ask(None) if c[0] in WEB_PORTS]
            for box in self.docker.running():
                if box.public and box.pid:
                    inner = set(box.public.values()) - set(DATABASE_PORTS)
                    listing += [(box.name, c) for c in self._ask(box.pid) if c[0] in inner]
        now, slow = {}, defaultdict(int)
        for where, (port, ip, remote_port, waiting, numbers) in listing:
            key = (where, port, ip, remote_port)
            answered, acked = numbers.get("bytes_sent", 0), numbers.get("bytes_acked", 0)
            encrypted = port in (443, 8443)
            # nothing but the encryption handshake has been answered, or the visitor stopped reading the answer
            unfinished = answered <= (7000 if encrypted else 100)
            stuck = waiting > 0 and self.before.get(key, (0, -1))[1] == acked
            age = self.before.get(key, (0, 0))[0] + 1 if unfinished or stuck else 0
            now[key] = (age, acked)
            if age >= 3 and not self.engine.is_safe(ip):  # seen three times, so 20 seconds or more
                slow[ip] += 1
        self.before = now
        total = sum(slow.values())
        for ip, n in slow.items():
            if (n >= SLOW_PER_ADDRESS or (total >= SLOW_TOTAL and n >= SLOW_SHARE)) and time.time() - self.told.get(ip, 0) > 600:
                self.told[ip] = time.time()
                self.emit(Event("network", "slow-connections", "Holding many connections open to exhaust the website", "medium", 100, ip,
                                detail={"open_unfinished_connections": n, "from_all_addresses": total}))
                self.cut(ip)
        if total >= SLOW_TOTAL and time.time() - self.told.get("all", 0) > 3600:
            self.told["all"] = time.time()
            self.emit(Event("network", "slow-connections", "Many addresses hold connections open to exhaust the website", "high", subject="slow",
                            detail={"open_unfinished_connections": total, "addresses": len(slow)}))

    @staticmethod
    def cut(ip: str) -> None:
        """Blocking stops new packets; this also frees what is already open. Not every kernel can do it."""
        if clean_ip(ip):
            subprocess.run(["ss", "-K", "dst", ip], capture_output=True, timeout=20)

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            self.check()
            stop.wait(10)


def database_of(container) -> str | None:
    """Which database a container runs, going by its image name and the ports it offers."""
    image = container.image.rsplit("/", 1)[-1].lower()
    for word, service in (("postg", "PostgreSQL"), ("pgvector", "PostgreSQL"), ("timescale", "PostgreSQL"), ("mariadb", "MySQL"),
                          ("mysql", "MySQL"), ("percona", "MySQL"), ("mongo", "MongoDB"), ("redis", "Redis"), ("valkey", "Redis")):
        if image.startswith(word):
            return service
    return next((DATABASE_PORTS[p] for p in container.ports if p in DATABASE_PORTS), None)
