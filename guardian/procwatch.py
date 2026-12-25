"""Looks at running programs every few seconds for the things an intruder starts.

Containers are covered too, because their programs are visible from the server itself.
"""
from __future__ import annotations

import logging
import os
import pwd
import re
import signal
import threading
from dataclasses import dataclass, field

from .config import Config
from .containers import Docker
from .engine import Engine
from .events import Event, clean_ip, redact

log = logging.getLogger("guardian.programs")
INTERVAL = 3
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "fish", "busybox"}
NETWORK_TOOLS = {"nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat", "telnet", "openssl"}
INTERPRETERS = {"python", "perl", "ruby", "php", "lua", "node", "awk", "gawk", "mawk"}
# programs that have no reason to start a command shell
SERVERS = {"nginx", "caddy", "postgres", "mysqld", "mariadbd", "mongod", "redis-server"}
TEMP = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/memfd:")
COPIERS = {"pg_dump", "pg_dumpall", "mysqldump", "mariadb-dump", "mongodump", "mongoexport"}
WEB_USERS = {"www-data", "nginx", "apache", "http", "caddy", "nobody"}
MINER_NAMES = re.compile(r"^(?:xmrig\S*|kdevtmpfsi|kinsing|minerd|cpuminer\S*|nbminer|t-rex|lolminer|ethminer)$")
MINER_ARGS = re.compile(r"\bstratum\+(?:tcp|ssl|tls)://|--donate-level\b|\brandomx\b", re.I)


@dataclass
class Program:
    pid: int
    started: int
    parent: int
    name: str
    exe: str
    args: list[str]
    links: dict[int, str] = field(default_factory=dict)

    @property
    def base(self) -> str:
        return re.sub(r"[\d.]+$", "", self.name) or self.name

    @property
    def is_bare_shell(self) -> bool:
        """A shell that takes its commands from its input, not from a script or -c."""
        return (self.base in SHELLS and all(a.startswith("-") for a in self.args[1:])
                and not any(re.fullmatch(r"-\w*c\w*", a) for a in self.args[1:]))

    def identity(self) -> dict:
        return {"pid": self.pid, "started": self.started}


def _stat(pid: int) -> tuple[str, int, int] | None:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return None
    # the name is in brackets and may itself contain brackets and spaces
    name, rest = text[text.index("(") + 1:text.rindex(")")], text[text.rindex(")") + 2:].split()
    return name, int(rest[1]), int(rest[19])


def _program(pid: int) -> Program | None:
    stat = _stat(pid)
    if not stat:
        return None
    try:
        exe = os.readlink(f"/proc/{pid}/exe")  # kernel threads have none
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            args = [a.decode("utf-8", "replace") for a in f.read(8000).split(b"\0") if a]
    except OSError:
        return None
    return Program(pid, stat[2], stat[1], stat[0], exe, args or [stat[0]])


def _links(pid: int, numbers=(0, 1, 2)) -> dict[int, str]:
    links = {}
    for number in numbers:
        try:
            links[number] = os.readlink(f"/proc/{pid}/fd/{number}")
        except OSError:
            continue
    return links


def _address(text: str) -> tuple[str | None, int]:
    """The kernel prints addresses as little-endian hex words."""
    host, port = text.split(":")
    raw = b"".join(bytes.fromhex(host[i:i + 8])[::-1] for i in range(0, len(host), 8))
    text = ".".join(map(str, raw)) if len(raw) == 4 else ":".join(raw[i:i + 2].hex() for i in range(0, 16, 2))
    return clean_ip(text), int(port, 16)


def connections(pid: int) -> tuple[dict[str, tuple[int, str, int]], set[int]]:
    """TCP connections in this program's network: socket number -> (local port, remote address, remote port)."""
    found, listening = {}, set()
    for table in ("tcp", "tcp6"):
        try:
            with open(f"/proc/{pid}/net/{table}") as f:
                rows = f.readlines()[1:]
        except OSError:
            continue
        for row in rows:
            part = row.split()
            _, local_port = _address(part[1])
            remote, remote_port = _address(part[2])
            if part[3] == "0A":
                listening.add(local_port)
            elif part[3] == "01" and remote:
                found[part[9]] = (local_port, remote, remote_port)
    return found, listening


def _is_loopback(ip: str) -> bool:
    return ip.startswith("127.") or ip == "::1"


def stop_program(action: dict) -> bool:
    return signal_program(action, signal.SIGKILL)


def signal_program(action: dict, number: int) -> bool:
    """Kill, freeze or resume exactly the program that was seen. Process numbers are reused, so the start time
    is checked while holding a handle that cannot move to another program."""
    try:
        handle = os.pidfd_open(action["pid"])
    except OSError:
        return False
    try:
        stat = _stat(action["pid"])
        if not stat or stat[2] != action["started"] or action["pid"] in (1, os.getpid()):
            return False
        signal.pidfd_send_signal(handle, number)
        return True
    except OSError:
        return False
    finally:
        os.close(handle)


class Watcher:
    def __init__(self, cfg: Config, engine: Engine, emit, docker: Docker):
        self.cfg, self.engine, self.emit, self.docker = cfg, engine, emit, docker
        self.reported: set[tuple[int, int, str]] = set()

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            self.check()
            stop.wait(INTERVAL)

    def check(self) -> None:
        programs = {}
        for name in os.listdir("/proc"):
            if name.isdigit() and int(name) != os.getpid():
                program = _program(int(name))
                if program:
                    programs[program.pid] = program
        self.reported = {r for r in self.reported if r[0] in programs and programs[r[0]].started == r[1]}
        piped_shells = {}
        for p in programs.values():
            if p.is_bare_shell:
                p.links = _links(p.pid)
                if p.links.get(0, "").startswith(("pipe:", "/")) and p.links.get(1, "").startswith("pipe:"):
                    piped_shells[p.links[1]] = p
        for p in programs.values():
            self._remote_control(p, piped_shells)
            self._where_from(p)
            self._miner(p)
            self._server_shell(p, programs.get(p.parent))
            self._database_copy(p, programs.get(p.parent))

    # --- the checks ---
    def _remote_control(self, p: Program, piped_shells: dict[str, Program]) -> None:
        if p.base not in SHELLS | NETWORK_TOOLS | INTERPRETERS:
            return
        links = p.links or _links(p.pid)
        shell = piped_shells.get(links.get(0, "")) if p.base in NETWORK_TOOLS else None
        if shell:  # mkfifo f; cat f | sh -i | nc attacker
            links = _links(p.pid, range(3, 12))
            numbers = [link[8:-1] for link in links.values() if link.startswith("socket:[")]
        elif links.get(0, "").startswith("socket:[") and links.get(0) == links.get(1):
            numbers = [links[0][8:-1]]
        else:
            return
        found, listening = connections(p.pid)
        for number in numbers:
            if number not in found:
                continue
            local_port, remote, remote_port = found[number]
            if _is_loopback(remote):
                continue
            incoming = local_port in listening
            if incoming and p.base not in SHELLS:
                continue  # an ordinary service that was handed its connection
            title = (f"Someone is connected to a command shell on port {local_port}" if incoming
                     else f"Remote control shell connected to {remote}")
            self._report(p, "revshell", title, {"remote": f"{remote}:{remote_port}"}, remote=remote,
                         also=[shell] if shell else [])
            return

    def _where_from(self, p: Program) -> None:
        if p.exe.startswith(TEMP) and not re.search(r"\b(?:runc|crun)", p.exe):  # container tools do this too
            hidden = p.exe.startswith("/memfd:")
            self._report(p, "tempexec", "Program running from memory only, with no file on disk" if hidden
                         else f"Program running from a temporary folder: {p.exe.removesuffix(' (deleted)')}", {},
                         severity="high")

    def _miner(self, p: Program) -> None:
        if MINER_NAMES.match(p.name) or MINER_NAMES.match(os.path.basename(p.exe.removesuffix(" (deleted)"))) or (
                p.base not in {"grep", "rg", "vim", "vi", "nano", "less", "cat", "tail"} | SHELLS
                and MINER_ARGS.search(" ".join(p.args))):
            self._report(p, "miner", f"Crypto miner running: {p.name}", {})

    def _server_shell(self, p: Program, parent: Program | None) -> None:
        if parent and p.base in SHELLS and parent.name in SERVERS and "archiver" not in " ".join(parent.args):
            self._report(p, "servershell", f"{parent.name} started a command shell", {"parent": parent.name})

    def _database_copy(self, p: Program, parent: Program | None) -> None:
        """Backups run as root or as the database's own user. The website copying the whole database is a theft."""
        if os.path.basename(p.exe) not in COPIERS and p.name not in COPIERS and not (p.name == "redis-cli" and "--rdb" in p.args):
            return
        try:
            user = pwd.getpwuid(os.stat(f"/proc/{p.pid}").st_uid).pw_name
        except (OSError, KeyError):
            user = ""
        above = parent.name if parent else ""
        if user in WEB_USERS or re.match(r"(?:php|apache2|httpd|nginx|node|gunicorn|uvicorn)", above):
            self._report(p, "db-copy", "The website started copying the whole database", {"user": user, "started_by": above})

    def _report(self, p: Program, kind: str, title: str, detail: dict, severity: str = "critical",
                remote: str | None = None, also: list[Program] = ()) -> None:
        if (p.pid, p.started, kind) in self.reported:
            return
        self.reported.add((p.pid, p.started, kind))
        container = self.docker.by_pid(p.pid)
        detail = {"program": redact(" ".join(p.args), 300), "file": redact(p.exe, 200), "pid": p.pid, **detail}
        actions = [{"type": "kill", **p.identity(), "name": redact(p.name, 40)}]
        if container:
            detail["container"] = container.name
            actions.append({"type": "pause", "container": container.id, "name": container.name})
        if remote and self.cfg.auto_kill and not self.engine.is_safe(remote):
            # The one thing Guardian stops without asking: a live shell in a stranger's hands.
            stopped = [stop_program(x.identity()) for x in (p, *also)]
            if self.cfg.auto_block:
                self.engine.block(remote, title, by="auto")
            if all(stopped):
                detail["stopped"] = "yes, Guardian ended it and blocked the address"
                actions = actions[1:]
        self.emit(Event("programs", kind, title, severity, subject=f"{kind}|{p.name}|{remote or p.exe}"[:200],
                        detail=detail, action=actions or None))
