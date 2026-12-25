"""Keeps a copy of every event on a second machine, and tells a watchdog service that this server is still alive.

Someone with root rights here can switch Guardian off and delete its history, but not what already left the server.
"""
from __future__ import annotations

import json
import logging
import socket
import ssl
import threading
import time
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .config import Config

log = logging.getLogger("guardian.remote")
LEVEL = {"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}  # syslog severities
FACILITY = 10  # security messages
BATCH = 200


def message(row, host: str) -> bytes:
    """One event in the standard syslog format (RFC 5424), with the details as JSON."""
    at = datetime.fromtimestamp(row["ts"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    text = json.dumps({"number": row["id"], "incident": row["incident"], "severity": row["severity"], "kind": row["kind"], "title": row["title"],
                       "address": row["ip"], "detail": json.loads(row["detail"] or "{}")}, ensure_ascii=True)
    return f"<{FACILITY * 8 + LEVEL.get(row['severity'], 6)}>1 {at} {host} guardian - {row['kind'] or '-'} - {text}".encode()


class Remote:
    def __init__(self, cfg: Config, store):
        self.cfg, self.store = cfg, store
        self.host = "".join(c if c.isalnum() or c in "-." else "-" for c in socket.gethostname())[:255] or "-"
        self.connection: socket.socket | None = None
        self.kind = ""
        self.beat = 0.0

    def _connect(self) -> None:
        part = urlsplit(self.cfg.remote_log)
        self.kind = part.scheme
        port = part.port or (6514 if self.kind == "tls" else 514)
        if self.kind == "udp":
            family, _, _, _, address = socket.getaddrinfo(part.hostname, port, type=socket.SOCK_DGRAM)[0]
            self.connection = socket.socket(family, socket.SOCK_DGRAM)
            self.connection.connect(address)
            return
        plain = socket.create_connection((part.hostname, port), 15)
        plain.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        self.connection = ssl.create_default_context().wrap_socket(plain, server_hostname=part.hostname) if self.kind == "tls" else plain

    def close(self) -> None:
        if self.connection:
            self.connection.close()
            self.connection = None

    def _gone(self) -> bool:
        """The other side hung up. Without this check, one message after that would be lost."""
        if self.kind == "udp":
            return False
        self.connection.settimeout(0.01)
        try:
            return self.connection.recv(1) == b""
        except (TimeoutError, ssl.SSLWantReadError):
            return False
        finally:
            self.connection.settimeout(15)

    def send_new(self) -> int:
        """Everything since last time, in order. After a broken connection it continues where it stopped."""
        last = self.store.get("remote_last")
        if last is None:
            last = self.store.row("SELECT COALESCE(MAX(id), 0) n FROM events")["n"]
            self.store.set("remote_last", last)
        rows = self.store.rows("SELECT e.*, i.ip FROM events e JOIN incidents i ON i.id=e.incident WHERE e.id>? ORDER BY e.id LIMIT ?", last, BATCH)
        if not rows:
            return 0
        if self.connection and self._gone():
            self.close()
        if not self.connection:
            self._connect()
        for row in rows:
            data = message(row, self.host)
            self.connection.sendall(data[:8000] if self.kind == "udp" else b"%d %s" % (len(data), data))
        self.store.set("remote_last", rows[-1]["id"])
        return len(rows)

    def heartbeat(self) -> None:
        if self.cfg.heartbeat_url and time.monotonic() - self.beat > 300:
            self.beat = time.monotonic()
            with urllib.request.urlopen(urllib.request.Request(self.cfg.heartbeat_url, headers={"User-Agent": "guardian-security"}), timeout=15):
                pass

    def run(self, stop: threading.Event) -> None:
        problem = ""
        while not stop.is_set():
            now, more = "", 0
            try:
                if self.cfg.remote_log:
                    more = self.send_new()
            except OSError as exc:
                self.close()
                now = f"the copy on the second machine is behind: {exc}"
            try:
                self.heartbeat()
            except (OSError, ValueError) as exc:
                now = now or f"the heartbeat was not accepted: {exc}"
            if now != problem:
                log.warning("%s", now) if now else log.info("the second machine is reachable again")
                problem = now
                self.store.set("remote_problem", now[:200])
            stop.wait(0.2 if more == BATCH else 15 if now else 2)
        self.close()
