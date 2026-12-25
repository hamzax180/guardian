"""Password guessing that no single address gives away, and accounts that change hands.

An ordinary limit counts per address and per minute. This remembers a whole day, and counts per account too.
"""
from __future__ import annotations

import hashlib
import ipaddress
import pwd
import statistics
import subprocess
import time

from .events import Event, ip_key

DAY, HOUR = 86400, 3600
# wrong passwords one address may enter in 24 hours. Mail programs repeat an old password by themselves.
PER_DAY = {"ssh": 12, "website": 30, "app": 30, "mail": 80, "ftp": 15, "database": 12}
NAMES = {"ssh": "SSH", "website": "the website", "app": "your app", "mail": "the mail server", "ftp": "the FTP server",
         "database": "the database"}
ADDRESSES_PER_ACCOUNT = 10     # different addresses that fail on one account within an hour
ADDRESSES_PER_WEBSITE = 60     # when the account is unknown and normal has not been learned yet
ACCOUNTS_PER_ADDRESS = 8

SCHEMA = """
CREATE TABLE IF NOT EXISTS guesses(ts REAL NOT NULL, service TEXT NOT NULL, account TEXT NOT NULL, key TEXT NOT NULL, ip TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS guesses_key ON guesses(service, key, ts);
CREATE INDEX IF NOT EXISTS guesses_account ON guesses(service, account, ts);
CREATE INDEX IF NOT EXISTS guesses_ts ON guesses(ts);
CREATE TABLE IF NOT EXISTS places(account TEXT NOT NULL, place TEXT NOT NULL, first REAL NOT NULL, last REAL NOT NULL, PRIMARY KEY(account, place));
"""


def place(ip: str) -> str:
    """The neighbourhood of an address, because phones and home connections change address all the time."""
    return str(ipaddress.ip_network(f"{ip}/{24 if ipaddress.ip_address(ip).version == 4 else 48}", strict=False))


def _short(account: str) -> str:
    return hashlib.sha256(account.strip().lower().encode()).hexdigest()[:20] if account else ""


class Guessing:
    def __init__(self, store, is_safe, ssh_passwords=None):
        self.store, self.is_safe = store, is_safe
        store.script(SCHEMA)
        self.told: dict[str, float] = {}
        self.under_attack: dict[tuple[str, str], float] = {}
        self.pruned = 0.0
        self._ssh_passwords = ssh_passwords
        self._asked = 0.0

    # --- entry point: every event passes here, most are not logins ---
    def look(self, event: Event) -> list[Event]:
        if not event.ip:
            return []
        if event.guess:
            return self._failed(event)
        if event.kind == "account-login":
            return self._signed_in(event)
        if event.source == "ssh" and event.kind == "login" and event.severity != "info":
            return self._ssh_login(event)
        return []

    def _once(self, what: str, seconds: float) -> bool:
        if time.time() - self.told.get(what, 0) < seconds:
            return False
        self.told[what] = time.time()
        if len(self.told) > 20000:
            self.told = {k: v for k, v in self.told.items() if v > time.time() - DAY}
        return True

    def _count(self, what: str, sql: str, *args) -> int:
        return self.store.row(f"SELECT COUNT({what}) n FROM guesses WHERE {sql}", *args)["n"]

    # --- wrong passwords ---
    def _failed(self, event: Event) -> list[Event]:
        now, service, key = event.ts, event.guess, ip_key(event.ip)
        if now < time.time() - DAY:
            return []
        account = event.subject if event.source == "accounts" else _short(event.detail.get("user", ""))
        self.store.run("INSERT INTO guesses VALUES(?,?,?,?,?)", now, service, account, key, event.ip)
        if time.time() - self.pruned > 600:
            self.pruned = time.time()
            self.store.run("DELETE FROM guesses WHERE ts<?", time.time() - DAY)
            self.store.run("DELETE FROM places WHERE last<?", time.time() - 180 * DAY)
        found = []
        name = NAMES.get(service, service)
        today = self._count("*", "service=? AND key=? AND ts>?", service, key, now - DAY)
        if today >= PER_DAY.get(service, 30) and self._once(f"slow:{service}:{key}", HOUR):
            found.append(Event("guessing", "slow-guess", f"Slow password guessing on {name}", "medium", 100, event.ip,
                               detail={"wrong_passwords_in_24_hours": today, "service": service}))
        if service == "app":
            accounts = self._count("DISTINCT account", "service=? AND key=? AND ts>?", service, key, now - HOUR)
            if accounts >= ACCOUNTS_PER_ADDRESS and self._once(f"stuffing:{key}", HOUR):
                found.append(Event("guessing", "stuffing", "Trying stolen passwords on many accounts", "medium", 100, event.ip,
                                   detail={"accounts_tried_in_1_hour": accounts, **self._got_in(key)}))
        return found + (self._campaign_account(event, service, account, name) if account and service != "app"
                        else self._campaign_website(service, name, now))

    def _got_in(self, key: str) -> dict:
        n = self.store.row("SELECT COUNT(*) n FROM places WHERE last>? AND place=?", time.time() - HOUR, place(key.split("/")[0]))["n"]
        return {"accounts_it_got_into": n, "note": "Reset the passwords of those accounts."} if n else {}

    def _known(self, ip: str) -> bool:
        """Someone has signed in from here before, so a typo must not lock them out."""
        key = ip_key(ip)
        return self.is_safe(ip) or any(who.endswith(f"@{key}") for who in self.store.get("known_logins", [])) or bool(
            self.store.row("SELECT 1 FROM places WHERE place=? AND first<?", place(ip), time.time() - DAY))

    def _block_group(self, rows, title: str, attempts: int) -> list[Event]:
        return [Event("guessing", "slow-guess", title, "low", 100, r["ip"], detail={"wrong_passwords": r["n"]})
                for r in rows if r["n"] >= attempts and not self._known(r["ip"]) and self._once(f"group:{r['key']}", HOUR)]

    def _campaign_account(self, event: Event, service: str, account: str, name: str) -> list[Event]:
        since = event.ts - HOUR
        rows = self.store.rows("SELECT key, MAX(ip) ip, COUNT(*) n FROM guesses WHERE service=? AND account=? AND ts>? GROUP BY key",
                               service, account, since)
        if len(rows) < ADDRESSES_PER_ACCOUNT:
            return []
        self.under_attack[(service, account)] = event.ts
        found, user = [], event.detail.get("user", "")
        if self._once(f"campaign:{service}:{account}", 6 * HOUR):
            possible = service != "ssh" or (self._exists(user) and self.ssh_passwords_allowed())
            detail = {"account": user, "addresses": len(rows), "wrong_passwords": sum(r["n"] for r in rows)}
            action = None
            if service == "ssh":
                detail["can_it_work"] = ("yes, SSH accepts passwords. Use keys and set PasswordAuthentication no." if possible
                                         else "no, SSH only accepts keys, or this user does not exist")
                action = {"type": "close_port", "port": 22} if possible else None
            found.append(Event("guessing", "campaign", f"Many addresses together are guessing the password of {user or 'one account'} on {name}",
                               "high" if possible else "low", subject=f"{service}:{account}", detail=detail, action=action))
        return found + self._block_group(rows, f"Part of a group guessing passwords on {name}", 2)

    def _campaign_website(self, service: str, name: str, now: float) -> list[Event]:
        rows = self.store.rows("SELECT key, MAX(ip) ip, COUNT(*) n FROM guesses WHERE service=? AND ts>? GROUP BY key", service, now - HOUR / 2)
        bucket, metric = int(now // 1800 * 1800), f"guessers:{service}"
        self.store.run("INSERT INTO traffic VALUES(?,?,?) ON CONFLICT(bucket,metric) DO UPDATE SET value=MAX(value,excluded.value)",
                       bucket, metric, len(rows))
        if len(rows) < 30:
            return []
        usual = [r["value"] for r in self.store.rows("SELECT value FROM traffic WHERE metric=? AND bucket<? AND bucket>?",
                                                     metric, bucket - 1800, bucket - 7 * DAY)]
        limit = max(30, 4 * statistics.median(usual)) if len(usual) >= 48 else ADDRESSES_PER_WEBSITE
        if len(rows) < limit:
            return []
        found = []
        self.under_attack[(service, "")] = now
        if self._once(f"campaign:{service}", 6 * HOUR):
            found.append(Event("guessing", "campaign", f"Many addresses together are trying passwords on {name}", "high", subject=service,
                               detail={"addresses_in_30_minutes": len(rows), "wrong_passwords": sum(r["n"] for r in rows),
                                       "advice": "Add a CAPTCHA to the login page and two-step login for admins."}))
        return found + self._block_group(rows, f"Part of a group trying passwords on {name}", 3)

    @staticmethod
    def _exists(user: str) -> bool:
        try:
            return bool(pwd.getpwnam(user))
        except (KeyError, ValueError):
            return False

    def ssh_passwords_allowed(self) -> bool:
        if self._ssh_passwords is None or (self._asked and time.time() - self._asked > HOUR):
            self._asked = time.time()
            try:
                out = subprocess.run(["sshd", "-T"], capture_output=True, text=True, timeout=10).stdout.lower()
            except (OSError, subprocess.TimeoutExpired):
                out = ""
            self._ssh_passwords = not ("passwordauthentication no" in out and "kbdinteractiveauthentication no" in out)
        return self._ssh_passwords

    # --- successful logins ---
    def _ssh_login(self, event: Event) -> list[Event]:
        user = event.detail.get("user", "")
        attacked = self.under_attack.get(("ssh", _short(user)), 0) > event.ts - 6 * HOUR
        if attacked and event.detail.get("method") != "publickey":
            return [Event("guessing", "guessed-login", f"SSH login as {user} with a password that many addresses were guessing", "high",
                          subject=f"ssh:{user}", detail={"user": user, "from": event.ip, "note": "If this was not you, block the address and change the password."},
                          action={"type": "block", "ip": event.ip})]
        return []

    def _signed_in(self, event: Event) -> list[Event]:
        """event.subject is the account. The first place an account is seen from is taken as normal."""
        now, here, account = event.ts, place(event.ip), event.subject
        places = {r["place"]: r for r in self.store.rows("SELECT * FROM places WHERE account=?", account)}
        self.store.run("INSERT INTO places VALUES(?,?,?,?) ON CONFLICT(account,place) DO UPDATE SET last=excluded.last", account, here, now, now)
        if self.is_safe(event.ip):
            return []
        user, found = event.detail.get("user", ""), []
        # people mistype on every device they own, so only this address's own mistakes count, or a crowd of addresses
        wrong = self._count("*", "service='app' AND account=? AND key=? AND ts>?", account, ip_key(event.ip), now - HOUR)
        crowd = self._count("DISTINCT key", "service='app' AND account=? AND ts>?", account, now - HOUR)
        tried = self._count("DISTINCT account", "service='app' AND key=? AND ts>?", ip_key(event.ip), now - HOUR)
        block = {"type": "block", "ip": event.ip}
        if here not in places and (tried >= 4 or (places and (wrong >= 3 or crowd >= 5))):
            found.append(Event("guessing", "account-theft", f"Someone probably got into the account {user}", "high", subject=f"theft:{account}",
                               action=block, detail={**event.detail, "from": event.ip, "wrong_passwords_before": wrong, "addresses_that_tried": crowd,
                                                     "other_accounts_tried_from_there": max(0, tried - 1),
                                                     "advice": "Sign that account out everywhere and reset its password."}))
        elif places and here not in places and any(w in event.detail.get("role", "") for w in ("admin", "owner", "staff", "root")):
            found.append(Event("guessing", "admin-login", f"Administrator {user} signed in from a new place", "medium", subject=f"admin:{account}",
                               action=block, detail={**event.detail, "from": event.ip, "known_places": len(places)}))
        busy = {p for p, r in places.items() if r["last"] > now - HOUR} | {here}
        if len(busy) >= 4 and self._once(f"places:{account}", 6 * HOUR):
            found.append(Event("guessing", "shared-account", f"The account {user} is used from {len(busy)} places at once", "medium",
                               subject=f"places:{account}", detail={**event.detail, "places_in_1_hour": sorted(busy)[:8]}))
        return found
