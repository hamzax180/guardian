"""SQLite storage, shared by the daemon and the command line tool."""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY, key TEXT NOT NULL, ip TEXT, title TEXT NOT NULL, severity TEXT NOT NULL,
  kinds TEXT NOT NULL, count INTEGER NOT NULL, first REAL NOT NULL, last REAL NOT NULL,
  blocked INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'open', due REAL,
  analysis TEXT, action TEXT);
CREATE INDEX IF NOT EXISTS incidents_key ON incidents(key, last);
CREATE INDEX IF NOT EXISTS incidents_due ON incidents(due) WHERE due IS NOT NULL;
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, incident INTEGER NOT NULL, ts REAL NOT NULL, source TEXT, kind TEXT,
  title TEXT, severity TEXT, score INTEGER, detail TEXT);
CREATE INDEX IF NOT EXISTS events_incident ON events(incident);
CREATE TABLE IF NOT EXISTS blocks(
  id INTEGER PRIMARY KEY, key TEXT NOT NULL, reason TEXT, created REAL NOT NULL, expires REAL NOT NULL,
  removed REAL, by TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS blocks_key ON blocks(key);
CREATE TABLE IF NOT EXISTS approvals(
  token TEXT PRIMARY KEY, incident INTEGER, action TEXT NOT NULL, created REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'waiting', result TEXT);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS traffic(bucket INTEGER, metric TEXT, value REAL NOT NULL, PRIMARY KEY(bucket, metric));
CREATE TABLE IF NOT EXISTS cases(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, incident INTEGER, topic TEXT, title TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'queued', created REAL NOT NULL, started REAL, finished REAL,
  tries INTEGER NOT NULL DEFAULT 0, told INTEGER NOT NULL DEFAULT 0, opinion TEXT, trace TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS cases_state ON cases(state);
CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""
EVENTS_KEPT_PER_INCIDENT = 100
APPROVAL_LIFETIME = 86400


class Store:
    def __init__(self, path: Path | str):
        self.lock, self.path = threading.RLock(), str(path)
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = sqlite3.connect(str(path), check_same_thread=False, timeout=15, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)
        if str(path) != ":memory:":
            os.chmod(path, 0o600)

    def lost(self) -> bool:
        """True when the journal was deleted while this program still writes to it. Nobody else would see what is written."""
        for number in os.listdir("/proc/self/fd"):
            try:
                if os.readlink(f"/proc/self/fd/{number}") == f"{self.path}-wal (deleted)":
                    return True
            except OSError:
                continue
        return False

    def run(self, sql: str, *args) -> sqlite3.Cursor:
        with self.lock:
            return self.db.execute(sql, args)

    def script(self, sql: str) -> None:
        with self.lock:
            self.db.executescript(sql)

    def rows(self, sql: str, *args) -> list[sqlite3.Row]:
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def row(self, sql: str, *args) -> sqlite3.Row | None:
        with self.lock:
            return self.db.execute(sql, args).fetchone()

    # --- small persistent values ---
    def get(self, key: str, default=None):
        row = self.row("SELECT value FROM kv WHERE key=?", key)
        return json.loads(row["value"]) if row else default

    def set(self, key: str, value) -> None:
        self.run("INSERT INTO kv VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 key, json.dumps(value))

    def mute(self, key: str, on: bool = True) -> None:
        """Muted sources are still recorded, but no longer reported."""
        muted = [k for k in self.get("muted", []) if k != key]
        self.set("muted", muted + [key] if on else muted)

    # --- blocks ---
    def active_block(self, key: str, now: float | None = None) -> sqlite3.Row | None:
        return self.row("SELECT * FROM blocks WHERE key=? AND removed IS NULL AND expires>? ORDER BY expires DESC",
                        key, now or time.time())

    def active_blocks(self) -> list[sqlite3.Row]:
        return self.rows("SELECT key, MAX(expires) expires, MIN(created) created, reason, by FROM blocks "
                         "WHERE removed IS NULL AND expires>? GROUP BY key ORDER BY created DESC", time.time())

    def add_block(self, key: str, reason: str, seconds: int, by: str) -> None:
        now = time.time()
        self.run("INSERT INTO blocks(key,reason,created,expires,by) VALUES(?,?,?,?,?)",
                 key, reason, now, now + seconds, by)

    def remove_block(self, key: str) -> int:
        """Also forgives earlier blocks, so the next one starts from the shortest duration."""
        return self.run("UPDATE blocks SET removed=? WHERE key=? AND removed IS NULL", time.time(), key).rowcount

    def past_blocks(self, key: str) -> int:
        return self.row("SELECT COUNT(*) n FROM blocks WHERE key=? AND removed IS NULL AND created>?",
                        key, time.time() - 30 * 86400)["n"]

    def last_unblock(self, key: str) -> float:
        return self.row("SELECT COALESCE(MAX(removed),0) t FROM blocks WHERE key=?", key)["t"]

    # --- approvals ---
    def ask(self, incident: int | None, action: dict) -> str:
        token = secrets.token_urlsafe(9)
        self.run("INSERT INTO approvals(token,incident,action,created) VALUES(?,?,?,?)",
                 token, incident, json.dumps(action), time.time())
        return token

    def claim(self, token: str, status: str) -> dict | None:
        """Take a waiting approval exactly once, even if the button is pressed twice."""
        with self.lock:
            cur = self.run("UPDATE approvals SET status=? WHERE token=? AND status='waiting' AND created>?",
                           status, token, time.time() - APPROVAL_LIFETIME)
            if cur.rowcount != 1:
                return None
            return json.loads(self.row("SELECT action FROM approvals WHERE token=?", token)["action"])

    def prune(self, keep_days: int) -> None:
        cutoff = time.time() - keep_days * 86400
        with self.lock:
            self.run("DELETE FROM events WHERE incident IN (SELECT id FROM incidents WHERE last<?)", cutoff)
            self.run("DELETE FROM incidents WHERE last<?", cutoff)
            self.run("DELETE FROM blocks WHERE expires<? AND created<?", cutoff, cutoff)
            self.run("DELETE FROM approvals WHERE created<?", cutoff)
            self.run("DELETE FROM traffic WHERE bucket<?", cutoff)
            self.run("DELETE FROM cases WHERE created<? AND state IN ('done','failed')", cutoff)
