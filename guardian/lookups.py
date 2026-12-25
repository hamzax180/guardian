"""What the AI may look at. Every function here only reads, and hides secrets before anything is returned.

The AI is steered by text that attackers can write, so there is deliberately nothing here that changes the
server, opens a file's contents, or contacts another machine.
"""
from __future__ import annotations

import glob
import grp
import json
import os
import pwd
import re
import stat
import subprocess
import time

from . import learned
from .config import Config
from .containers import Docker
from .events import clean_ip, ip_key, redact
from .procwatch import _program
from .store import Store

LOG_BYTES = 8_000_000
# places from which programs start by themselves, which is how intruders come back after a restart
STARTUP = ["/etc/systemd/system/*", "/etc/systemd/system/*/*", "/run/systemd/system/*", "/usr/lib/systemd/system/*", "/etc/cron.*/*",
           "/etc/crontab", "/var/spool/cron/crontabs/*", "/var/spool/cron/*", "/etc/rc.local", "/etc/init.d/*", "/etc/ld.so.preload",
           "/etc/profile.d/*", "/etc/pam.d/*", "/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys", "/root/.bashrc", "/root/.profile",
           "/home/*/.bashrc", "/home/*/.profile", "/home/*/.config/systemd/user/*", "/etc/update-motd.d/*"]


def _time(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def _owner(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


class Lookups:
    def __init__(self, cfg: Config, store: Store, docker: Docker | None = None):
        self.cfg, self.store, self.docker = cfg, store, docker or Docker(False)

    # --- each returns plain data ---
    def events(self, hours: float, contains: str) -> list | str:
        """Recorded security events."""
        hours = min(max(float(hours), 0.1), 24 * 30)
        rows = self.store.rows(
            "SELECT e.ts, e.source, e.kind, e.title, e.severity, e.detail, i.ip, i.id FROM events e JOIN incidents i "
            "ON i.id=e.incident WHERE e.ts>? ORDER BY e.ts DESC LIMIT 4000", time.time() - hours * 3600)
        text = contains.lower()
        chosen = [r for r in rows if not text or text in f"{r['ip']} {r['kind']} {r['title']} {r['detail']}".lower()]
        return [{"time": _time(r["ts"]), "sensor": r["source"], "kind": r["kind"], "severity": r["severity"], "what": r["title"],
                 "ip": r["ip"], "incident": r["id"], "detail": r["detail"][:500]} for r in chosen[:40]] or "nothing recorded"

    def web_requests(self, ip: str) -> dict | str:
        """What one address did on the website, including the requests that raised no alarm."""
        address = clean_ip(ip)
        if not address:
            return "that is not an IP address"
        paths = [p for pattern in self.cfg.access_logs for p in glob.glob(pattern)]
        paths += [c.log_path for c in self.docker.running() if c.is_front and c.log_path]
        needle = re.compile(rf"(?<![\d.:a-f]){re.escape(address)}(?![\d.:a-f])".encode())
        lines: list[bytes] = []
        for path in paths[:50]:
            try:
                with open(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as f:
                    f.seek(max(0, os.fstat(f.fileno()).st_size - LOG_BYTES))
                    lines += [line for line in f if needle.search(line[:600])]
            except OSError:
                continue
        statuses: dict[str, int] = {}
        for line in lines:
            m = re.search(rb'" (\d{3}) |\\?"status\\?":(\d{3})', line)
            if m:
                code = (m[1] or m[2]).decode()
                statuses[code] = statuses.get(code, 0) + 1
        shown = lines if len(lines) <= 30 else lines[:10] + lines[-20:]
        return {"requests_found": len(lines), "by_status": statuses,
                "lines": [redact(line.decode("utf-8", "replace"), 350) for line in shown]} if lines else "no requests in the logs"

    def programs(self) -> list:
        """Running programs that are worth a look: shells, unusual locations, high CPU time."""
        ticks, rows = os.sysconf("SC_CLK_TCK"), []
        for name in filter(str.isdigit, os.listdir("/proc")):
            p = _program(int(name))
            if not p:
                continue
            try:
                owner = os.stat(f"/proc/{name}").st_uid
                with open(f"/proc/{name}/stat") as f:
                    cpu = sum(map(int, f.read().rsplit(")", 1)[1].split()[11:13])) / ticks
            except (OSError, ValueError):
                continue
            box = self.docker.by_pid(p.pid)
            rows.append({"pid": p.pid, "parent": p.parent, "user_id": owner, "cpu_seconds": round(cpu), "file": redact(p.exe, 150),
                         "command": redact(" ".join(p.args), 160), **({"container": box.name} if box else {})})
        rows.sort(key=lambda r: -r["cpu_seconds"])
        return rows[:60]

    def connections(self) -> list | str:
        """Open network connections with other machines."""
        proc = subprocess.run(["ss", "-Hntup", "state", "established"], capture_output=True, text=True, timeout=15)
        rows = [re.sub(r"\s+", " ", line) for line in proc.stdout.splitlines() if "127.0.0.1" not in line and "[::1]" not in line]
        return [redact(r, 220) for r in rows[:60]] or "none"

    def file_facts(self, path: str) -> dict | str:
        """Owner, size and times of a file or folder, and what changed next to it at about the same time. Never its contents."""
        try:
            info = os.lstat(path)
        except (OSError, ValueError):
            return "it does not exist"

        near = []
        folder = path if stat.S_ISDIR(info.st_mode) else os.path.dirname(path)
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    other = entry.stat(follow_symlinks=False)
                    if abs(other.st_ctime - info.st_ctime) < 3600 and entry.path != path:
                        near.append({"path": redact(entry.path, 200), "changed": _time(other.st_ctime), "owner": _owner(other.st_uid)})
                    if len(near) >= 20:
                        break
        except OSError:
            pass
        return {"path": redact(path, 200), "type": "folder" if stat.S_ISDIR(info.st_mode) else "file", "bytes": info.st_size,
                "owner": _owner(info.st_uid), "permissions": oct(stat.S_IMODE(info.st_mode)), "modified": _time(info.st_mtime),
                "changed": _time(info.st_ctime), "changed_within_an_hour_in_same_folder": near}

    def overview(self) -> dict:
        """The state of the server's protection."""
        return {"sensors": self.store.get("sensors", {}), "scans": self.store.get("scans"),
                "blocked_now": [{"address": b["key"], "reason": b["reason"], "until": _time(b["expires"])}
                                for b in self.store.active_blocks()[:30]],
                "closed_ports": self.store.get("closed_ports", []), "exposed_services": self.store.get("exposed", []),
                "containers": [{"name": c.name, "image": c.image, "public_ports": list(c.public)} for c in self.docker.running()[:40]],
                "ssh_logins_seen": self.store.get("known_logins", [])[-20:], "time_now": _time(time.time())}

    def unflagged(self) -> list | str:
        """Website requests that look unusual although no rule matched them."""
        return learned.unflagged(self.cfg, self.docker) or "every unusual request in the logs was already recognised"

    # --- who and where ---
    def attackers(self, days: float) -> list | str:
        """Everyone who attacked, with how patient they are. Those who stay below the limits show up here too."""
        since = time.time() - min(max(float(days), 1), 90) * 86400
        found: dict[str, dict] = {}
        for r in self.store.rows("SELECT i.ip, i.key, i.title, i.kinds, i.count, i.first, i.last, i.severity FROM incidents i WHERE i.ip IS NOT NULL "
                                 "AND i.last>? AND EXISTS(SELECT 1 FROM events e WHERE e.incident=i.id AND e.score>0) ORDER BY i.last DESC", since):
            a = found.setdefault(r["ip"], {"ip": r["ip"], "events": 0, "days_seen": set(), "kinds": set(), "first": r["first"], "last": r["last"],
                                           "blocked_now": bool(self.store.active_block(r["key"][3:]))})
            a["events"] += r["count"]
            a["kinds"].update(json.loads(r["kinds"]))
            a["days_seen"].update(time.strftime("%j", time.localtime(t)) for t in (r["first"], r["last"]))
            a["first"] = min(a["first"], r["first"])
        rows = sorted(found.values(), key=lambda a: (-len(a["days_seen"]), -a["events"]))[:40]
        return [{**a, "days_seen": len(a["days_seen"]), "kinds": sorted(a["kinds"]), "first": _time(a["first"]), "last": _time(a["last"])}
                for a in rows] or "nobody"

    def related(self, ip: str) -> list | str:
        """Other attackers who look like the same person: same neighbourhood, same tool, same requests."""
        address = clean_ip(ip)
        if not address:
            return "that is not an IP address"

        def neighbourhood(a: str) -> str:
            return a.rsplit(".", 1)[0] if "." in a else ":".join(a.split(":")[:3])

        marks: dict[str, dict[str, set]] = {}
        for r in self.store.rows("SELECT i.ip, e.detail FROM events e JOIN incidents i ON i.id=e.incident WHERE i.ip IS NOT NULL AND e.score>0 "
                                 "AND e.ts>? ORDER BY e.ts DESC LIMIT 20000", time.time() - 7 * 86400):
            detail = json.loads(r["detail"])
            mark = marks.setdefault(r["ip"], {"tool": set(), "request": set()})
            for name, field in (("tool", "agent"), ("request", "request")):
                if isinstance(detail.get(field), str) and len(detail[field]) > 8:
                    mark[name].add(detail[field][:200])
        own, found = marks.get(address, {"tool": set(), "request": set()}), []
        common = {t for t in own["tool"] if sum(t in m["tool"] for m in marks.values()) > max(5, len(marks) // 3)}  # a tool everyone uses proves nothing
        for other, mark in marks.items():
            shares = [text for text, yes in (("same network", neighbourhood(other) == neighbourhood(address)),
                                             ("same tool", bool((mark["tool"] & own["tool"]) - common)),
                                             ("same requests", len(mark["request"] & own["request"]) >= 2)) if yes]
            if other != address and shares:
                found.append({"ip": other, "shares": shares, "blocked_now": bool(self.store.active_block(ip_key(other)))})
        return sorted(found, key=lambda f: -len(f["shares"]))[:30] or "no other attacker looks like this one"

    # --- the server itself ---
    def startup(self) -> list | str:
        """Files that make programs start by themselves or let someone log in, newest first."""
        rows = {}
        for pattern in STARTUP:
            for path in glob.glob(pattern)[:3000]:
                try:
                    info = os.lstat(path)
                except OSError:
                    continue
                if not stat.S_ISDIR(info.st_mode):
                    rows[path] = (info.st_ctime, info.st_mtime, info.st_uid)
        newest = sorted(rows.items(), key=lambda r: -r[1][0])[:40]
        return [{"path": redact(path, 200), "changed": _time(c), "modified": _time(m), "owner": _owner(uid)} for path, (c, m, uid) in newest] or "none found"

    def accounts(self) -> dict:
        """Who can log in to this server, and who has full rights."""
        people = []
        for p in pwd.getpwall():
            if p.pw_uid and p.pw_shell.rsplit("/", 1)[-1] in ("nologin", "false", "sync", ""):
                continue
            keys = os.path.join(p.pw_dir, ".ssh/authorized_keys")
            try:
                with open(keys, "rb") as f:
                    count = sum(1 for line in f.read(1_000_000).splitlines() if line.strip() and not line.startswith(b"#"))
                changed = _time(os.stat(keys).st_ctime)
            except OSError:
                count, changed = 0, None
            people.append({"name": p.pw_name, "user_id": p.pw_uid, "shell": p.pw_shell, "ssh_keys": count, "ssh_keys_changed": changed})
        rights = {g.gr_name: g.gr_mem for g in grp.getgrall() if g.gr_name in ("sudo", "wheel", "admin", "docker", "root") and g.gr_mem}
        return {"can_log_in": people[:60], "groups_with_full_rights": rights, "account_files_changed": {
            path: _time(os.stat(path).st_ctime) for path in ("/etc/passwd", "/etc/shadow", "/etc/sudoers") if os.path.exists(path)},
            "ssh_logins_seen": self.store.get("known_logins", [])[-30:]}

    def listening(self) -> list | str:
        """Doors: programs that wait for connections."""
        proc = subprocess.run(["ss", "-Hlntup"], capture_output=True, text=True, timeout=15)
        traps, rows = self.store.get("trap_ports", []), []
        for line in proc.stdout.splitlines():
            part = line.split()
            if len(part) < 5:
                continue
            address, _, port = part[4].rpartition(":")
            name = re.search(r'\(\("([^"]+)",pid=(\d+)', line)
            rows.append({"protocol": part[0], "address": address, "port": port, "program": redact(name[1], 60) if name else "unknown",
                         "only_this_server": address.strip("[]").split("%")[0].startswith(("127.", "::1")),
                         **({"note": "a trap that Guardian opened"} if port.isdigit() and int(port) in traps else {})})
        return rows[:80] or "none"

    def traffic(self) -> list | str:
        """Website visits and attack events per day."""
        days: dict[str, dict] = {}
        for r in self.store.rows("SELECT bucket, metric, value FROM traffic WHERE bucket>?", time.time() - 14 * 86400):
            row = days.setdefault(time.strftime("%Y-%m-%d", time.localtime(r["bucket"])), {})
            row[r["metric"]] = row.get(r["metric"], 0) + round(r["value"])
        return [{"day": day, **row} for day, row in sorted(days.items())] or "nothing recorded yet"

    def past_cases(self, contains: str) -> list | str:
        """What the team concluded before, and what the owner thought of it."""
        text, found = contains.lower(), []
        for r in self.store.rows("SELECT * FROM cases WHERE state='done' ORDER BY id DESC LIMIT 300"):
            result = json.loads(r["trace"]).get("result") or {}
            words = f"{r['title']} {result.get('summary', '')} {json.dumps(result.get('story', []))}"
            if not text or text in words.lower():
                found.append({"case": r["id"], "when": _time(r["created"]), "about": r["title"], "verdict": result.get("verdict"),
                              "got_in": result.get("got_in"), "summary": result.get("summary"),
                              **({"the_owner_said": json.loads(r["opinion"])} if r["opinion"] else {})})
        return found[:15] or "no earlier case"

    # --- the bridge to the model ---
    def run(self, name: str, given: dict) -> tuple[str, bool]:
        """Returns the answer and whether it is an error. Inputs come from the model, so nothing about them is assumed."""
        spec = next((t for t in TOOLS if t["name"] == name), None)
        fields = spec["input_schema"]["properties"] if spec else {}
        types = {"string": str, "number": (int, float)}
        if not spec or not isinstance(given, dict) or set(given) != set(fields) or not all(
                isinstance(given[k], types[v["type"]]) and not isinstance(given[k], bool) for k, v in fields.items()):
            return "That look-up does not exist." if not spec else f"The input is wrong. It needs exactly: {', '.join(fields) or 'nothing'}.", True
        try:
            answer = getattr(self, name)(**given)
        except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
            return f"The look-up failed: {type(exc).__name__}", True
        text = json.dumps(answer, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e")
        return (text if len(text) <= 24000 else text[:24000] + "... (cut short)"), False


def _tool(name: str, description: str, **fields) -> dict:
    return {"name": name, "description": description, "strict": True, "input_schema": {
        "type": "object", "properties": fields, "required": list(fields), "additionalProperties": False}}


TOOLS = [
    _tool("events", "Security events recorded on this server, newest first, at most 40. Use it to see what else happened around "
          "an incident or what one address did. An address, a kind such as webshell, or any word can be used as the filter.",
          hours={"type": "number", "description": "How far back to look, up to 720"},
          contains={"type": "string", "description": "Only events containing this text; empty for all"}),
    _tool("web_requests", "Every website request from one IP address that is still in the logs, also the harmless-looking ones, "
          "with a count per status code. Use it to judge whether an attack got through: look for 200 or 302 answers to requests "
          "that follow the attack, new files being requested, or admin pages opening.",
          ip={"type": "string", "description": "The address"}),
    _tool("programs", "The 60 running programs that used the most CPU time, with their file, command line, parent and container."),
    _tool("connections", "Open network connections between this server and other machines, with the program that owns each."),
    _tool("file_facts", "Owner, size, permissions and times of one file or folder, and what else changed beside it within an hour. "
          "It does not show contents.", path={"type": "string", "description": "Absolute path"}),
    _tool("overview", "Protection status: sensors, last scan results, blocked addresses, closed and exposed ports, containers, "
          "and which SSH logins have been seen."),
    _tool("unflagged", "Website requests that look unusual although no rule recognised them, the strangest first, with who sent them and how the "
          "website answered. Use it to find attacks that were missed."),
    _tool("attackers", "Everyone who attacked this server in the last days, with how many days they came back, what they tried and whether they are "
          "blocked now. The patient ones come first. Use it to find someone who stays below the limits.",
          days={"type": "number", "description": "How far back to look, 1 to 90"}),
    _tool("related", "Other attackers of the last week who look like the same person as this address: same network, same unusual tool, or the same "
          "requests. Use it to see whether one attacker uses several addresses.", ip={"type": "string", "description": "The address"}),
    _tool("startup", "The 40 most recently changed files that make programs start by themselves or let someone log in: systemd units, cron, "
          "shell profiles, SSH key files, ld.so.preload. Intruders use these to come back. Shows names, owners and times, not contents."),
    _tool("accounts", "Who can log in to this server: accounts with a shell, how many SSH keys each has and when they changed, and who has full rights."),
    _tool("listening", "Every program that waits for connections, with its port and whether only this server can reach it."),
    _tool("traffic", "Website visits and attack events per day for two weeks, to see what is normal and what is not."),
    _tool("past_cases", "Earlier cases of this team that contain a word or address: the verdict, a summary, and what the owner said about it. Use it to "
          "avoid repeating a mistake.", contains={"type": "string", "description": "A word or address; empty for the newest"}),
]
