"""Turns events into incidents and decides which addresses to block.

Blocking is decided here by fixed rules only. The AI analyst never sees a way to block or
unblock directly, because attackers write part of the text it reads.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import subprocess
import threading
import time

from .config import Config
from .events import Event, ip_key, rank
from .firewall import Firewall, FirewallError
from .guessing import Guessing
from .store import EVENTS_KEPT_PER_INCIDENT, Store

log = logging.getLogger("guardian.engine")
INCIDENT_WINDOW = 1800
SETTLE_SECONDS = 15        # let an attack show more of itself before it is analysed
STALE_EVENT = 3600
LINK_WINDOW = 7200
# Signs that someone is inside, grouped so that one thing seen twice does not count as two.
INSIDE = {"webshell": "files", "malware": "files", "revshell": "programs", "miner": "programs",
          "servershell": "programs", "compromise": "login", "ransomware": "files", "skimmer": "files", "rootkit": "hiding",
          # weaker: an administrator can cause these, so they only add to one of the above
          "tempexec": "programs", "decoy": "bait", "file-change": "changes", "new-port": "changes",
          "upload-code": "files", "hidden-code": "files", "defaced": "files", "mass-delete": "damage", "db-copy": "theft",
          "outbound": "theft", "traffic-out": "theft", "sensor-down": "cover"}
STRONG = {"webshell", "malware", "revshell", "miner", "servershell", "compromise", "ransomware", "skimmer", "rootkit"}
ALWAYS_SAFE = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def own_addresses() -> list:
    try:
        out = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=10).stdout
        return [ipaddress.ip_network(a["local"]) for i in json.loads(out or "[]")
                for a in i.get("addr_info", []) if a.get("local")]
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []


class Engine:
    def __init__(self, cfg: Config, store: Store, firewall: Firewall, block_private: bool = False,
                 own: list | None = None):
        self.cfg, self.store, self.firewall = cfg, store, firewall
        self.own = own_addresses() if own is None else own
        self.safe = cfg.networks() + self.own + ([] if block_private else ALWAYS_SAFE)
        if block_private:
            self.safe += [ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128")]
        self.scores: dict[str, tuple[float, float]] = {}
        self.ssh_failures: dict[str, float] = {}
        self.processed = 0
        self.guessing = Guessing(store, self.is_safe)
        self.lock = threading.RLock()  # Telegram buttons act from another thread

    def start(self) -> None:
        now = time.time()
        self.firewall.setup(self.safe, [(b["key"], b["expires"] - now) for b in self.store.active_blocks()],
                            self.store.get("closed_ports", []), int(self.store.get("lockdown_until", 0) - now))

    def is_safe(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr.version == n.version and addr in n for n in self.safe)

    def is_own(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr.version == n.version and addr in n for n in self.own)

    # --- scoring ---
    def _score(self, key: str, event: Event) -> float:
        score, last = self.scores.get(key, (0.0, event.ts))
        if self.store.last_unblock(key) > last:
            score = 0.0
        score *= 0.5 ** (max(0.0, event.ts - last) / self.cfg.score_half_life)
        score += event.score
        self.scores[key] = (score, max(last, event.ts))
        if len(self.scores) > 50000:
            cutoff = time.time() - 6 * self.cfg.score_half_life
            self.scores = {k: v for k, v in self.scores.items() if v[1] > cutoff}
        return score

    def _correlate(self, event: Event) -> None:
        """A login that follows failed guesses from the same address means a password was found."""
        if event.source != "ssh" or not event.ip:
            return
        key = ip_key(event.ip)
        if event.kind == "bruteforce":
            self.ssh_failures[key] = self.ssh_failures.get(key, 0) + 1
            if len(self.ssh_failures) > 50000:
                self.ssh_failures.clear()
        elif event.kind == "login":
            failures = self.ssh_failures.pop(key, 0)
            if failures >= 5:
                event.kind, event.severity = "compromise", "critical"
                event.title = f"SSH login succeeded after {int(failures)} failed attempts"
            else:
                known = self.store.get("known_logins", [])
                who = f"{event.detail.get('user')}@{key}"
                if who in known:
                    event.severity = "info"
                else:
                    self.store.set("known_logins", (known + [who])[-500:])

    def process(self, event: Event) -> int | None:
        """Handle one event. Returns the incident id, or None if it was not worth recording."""
        with self.lock:
            return self._process(event)

    def _process(self, event: Event) -> int | None:
        self.processed += 1
        self._correlate(event)
        for more in self.guessing.look(event):
            self._process(more)
        if event.severity == "info" and not event.score:
            return None
        blocked_now = False
        if event.ip and event.score:
            key = ip_key(event.ip)
            # counted here because only the first events of an incident are stored
            self.store.run("INSERT INTO traffic VALUES(?,'attacks',1) ON CONFLICT(bucket,metric) DO UPDATE SET value=value+1",
                           int(event.ts // 600 * 600))
            score = self._score(key, event)
            if (score >= self.cfg.block_threshold and self.cfg.auto_block and not self.is_safe(event.ip)
                    and time.time() - event.ts < STALE_EVENT and not self.store.active_block(key)):
                blocked_now = self.block(event.ip, event.title, by="auto")
        incident = self._record(event, blocked_now)
        if event.kind in INSIDE:
            self._link(event)
        return incident

    def _link(self, event: Event) -> None:
        """Separate alarms that belong together are one break-in, and are reported as one story."""
        since = time.time() - LINK_WINDOW
        rows = self.store.rows(f"SELECT ts, kind, title FROM events WHERE ts>? AND kind IN ({','.join('?' * len(INSIDE))}) "
                               "ORDER BY ts", since, *INSIDE)
        kinds = {r["kind"] for r in rows}
        if not kinds & STRONG or len({INSIDE[k] for k in kinds}) < 2:
            return
        told = self.store.get("breakin", {"at": 0, "kinds": []})
        if told["at"] > since and kinds <= set(told["kinds"]):
            return
        self.store.set("breakin", {"at": time.time(), "kinds": sorted(kinds)})
        steps: dict[str, float] = {}
        for r in rows:
            steps.setdefault(r["title"], r["ts"])
        suspects = [r["ip"] for r in self.store.rows(
            "SELECT ip, MAX(last) seen FROM incidents WHERE ip IS NOT NULL AND last>? AND severity<>'low' "
            "GROUP BY ip ORDER BY seen DESC LIMIT 5", since)]
        story = [f"{time.strftime('%H:%M', time.localtime(ts))} {title}"[:160] for title, ts in steps.items()]
        if len(story) > 14:  # how it began matters as much as where it got to
            story = story[:5] + [f"... {len(story) - 14} more steps ..."] + story[-9:]
        detail = {"timeline": story,
                  "attacked_just_before": suspects}
        if self.cfg.auto_lockdown:
            self.lockdown(self.cfg.lockdown_minutes * 60)
            detail["locked_down"] = f"yes, for {self.cfg.lockdown_minutes} minutes"
        self._record(Event("guardian", "breakin", "Break-in: several signs that someone is inside the server", "critical",
                           subject="breakin", detail=detail,
                           action={"type": "lockdown", "minutes": self.cfg.lockdown_minutes}), False)

    @staticmethod
    def _fit(detail: dict) -> str:
        """Long details lose their longest part, never their shape."""
        while len(text := json.dumps(detail)) > 4000 and detail:
            longest = max(detail, key=lambda k: len(json.dumps(detail[k])))
            value = detail[longest]
            detail = {**detail, longest: value[:len(value) // 2]} if isinstance(value, (str, list)) and len(value) > 1 \
                else {k: v for k, v in detail.items() if k != longest}
        return text

    def _record(self, event: Event, blocked_now: bool) -> int:
        now = time.time()
        row = self.store.row("SELECT * FROM incidents WHERE key=? AND last>? ORDER BY id DESC LIMIT 1",
                             event.key, now - INCIDENT_WINDOW)
        notable = (rank(event.severity) >= rank(self.cfg.notify_min_severity)
                   and event.key not in self.store.get("muted", []))
        due = now + SETTLE_SECONDS if notable else None
        action = json.dumps(event.action) if event.action else None
        if row is None:
            incident = self.store.run(
                "INSERT INTO incidents(key,ip,title,severity,kinds,count,first,last,blocked,due,action) "
                "VALUES(?,?,?,?,?,1,?,?,?,?,?)", event.key, event.ip, event.title, event.severity,
                json.dumps([event.kind]), now, now, int(blocked_now), due, action).lastrowid
            count = 1
        else:
            incident, count = row["id"], row["count"] + 1
            worse = rank(event.severity) > rank(row["severity"])
            kinds = json.loads(row["kinds"])
            if event.kind not in kinds:
                kinds = (kinds + [event.kind])[:20]
            # Report again only when it got worse; more of the same just raises the count.
            next_due = row["due"] or (due if worse else None)
            self.store.run(
                "UPDATE incidents SET count=?, last=?, kinds=?, severity=?, title=?, blocked=MAX(blocked,?), due=?, "
                "action=COALESCE(?,action) WHERE id=?", count, now, json.dumps(kinds),
                event.severity if worse else row["severity"], event.title if worse else row["title"],
                int(blocked_now), next_due, action, incident)
        if count <= EVENTS_KEPT_PER_INCIDENT:
            self.store.run("INSERT INTO events(incident,ts,source,kind,title,severity,score,detail) "
                           "VALUES(?,?,?,?,?,?,?,?)", incident, event.ts, event.source, event.kind, event.title,
                           event.severity, event.score, self._fit(event.detail))
        return incident

    # --- blocking ---
    def block(self, ip: str, reason: str, by: str, seconds: int | None = None) -> bool:
        if self.is_safe(ip):
            log.warning("not blocking %s: it is on the never-block list", ip)
            return False
        key = ip_key(ip)
        if seconds is None:
            steps = self.cfg.block_durations
            seconds = steps[min(self.store.past_blocks(key), len(steps) - 1)]
        try:
            self.firewall.block(key, seconds)
        except FirewallError as exc:
            log.error("could not block %s: %s", key, exc)
            return False
        self.store.add_block(key, reason, seconds, by)
        log.warning("blocked %s for %d minutes: %s", key, seconds // 60, reason)
        return True

    def unblock(self, ip: str) -> bool:
        key = ip_key(ip)
        with self.lock:
            self.firewall.unblock(key)
            self.scores.pop(key, None)
            removed = self.store.remove_block(key)
        log.warning("unblocked %s", key)
        return removed > 0

    # --- doors ---
    def close_port(self, port: int) -> None:
        """Nobody outside can open this port any more, except addresses on the never-block list."""
        with self.lock:
            self.firewall.close_port(port)
            self.store.set("closed_ports", sorted({*self.store.get("closed_ports", []), port}))
        log.warning("closed port %d to the outside", port)

    def open_port(self, port: int) -> bool:
        with self.lock:
            closed = self.store.get("closed_ports", [])
            self.firewall.open_port(port)
            self.store.set("closed_ports", [p for p in closed if p != port])
        log.warning("opened port %d again", port)
        return port in closed

    def lockdown(self, seconds: int) -> None:
        """No new connections from outside for a while, except from the never-block list."""
        with self.lock:
            self.firewall.lockdown(seconds)
            self.store.set("lockdown_until", time.time() + seconds)
        log.warning("lockdown for %d minutes", seconds // 60)

    def unlock(self) -> None:
        with self.lock:
            self.firewall.unlock()
            self.store.set("lockdown_until", 0)
        log.warning("lockdown ended")
