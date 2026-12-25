"""Looks for programs, kernel modules and ports that hide themselves, and for system tools that were swapped.

It asks the same question in two ways. A rootkit usually hides from the first and forgets the second.
"""
from __future__ import annotations

import errno
import logging
import os
import re
import shutil
import socket
import subprocess
import time

from .events import Event, count, redact
from .leaks import new_only

log = logging.getLogger("guardian.rootkit")
MODULES = "/proc/1/root/lib/modules"  # the service's own sandbox hides /lib/modules
ROOT_RIGHTS_ODD = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/var/www/", "/srv/", "/root/", "/opt/")


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _status(pid: int) -> dict[str, str]:
    return dict(line.split(":\t", 1) for line in _read(f"/proc/{pid}/status").splitlines() if ":\t" in line)


def hidden_programs() -> list[int]:
    """Process numbers that react to a signal but are missing from the list of programs."""
    highest = int(_read("/proc/sys/kernel/pid_max") or 32768)
    suspects = []
    for pid in range(2, highest + 1):
        if pid % 20000 == 0:
            time.sleep(0.01)  # stay out of the way
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        except PermissionError:
            pass
        except OSError:
            continue
        suspects.append(pid)
    listed = {int(n) for n in os.listdir("/proc") if n.isdigit()}
    hidden = []
    for pid in set(suspects) - listed:
        status = _status(pid)
        leader = int(status.get("Tgid", pid))
        if leader != pid and leader in listed:
            continue  # a thread of a visible program; those are not listed separately
        hidden.append(pid)
    time.sleep(0.2)
    listed = {int(n) for n in os.listdir("/proc") if n.isdigit()}
    return sorted(p for p in hidden if p not in listed and _alive(p) and int(_status(p).get("Tgid", p)) not in listed)


def covered_programs() -> list[int]:
    """An empty folder mounted over a program's entry makes it vanish from ps and top. A favourite of crypto miners."""
    return sorted({int(m[1]) for m in re.finditer(r"^\d+ \d+ \S+ \S+ /proc/(\d+)(?:/\S*)? ", _read("/proc/1/mountinfo"), re.M)})


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def hidden_modules() -> list[str]:
    listed = {line.split()[0] for line in _read("/proc/modules").splitlines()}
    try:
        loaded = {n for n in os.listdir("/sys/module") if os.path.exists(f"/sys/module/{n}/initstate")}
    except OSError:
        return []
    return sorted(loaded - listed) if listed or loaded else []


def foreign_modules() -> list[str]:
    """Loaded kernel modules that are not among the files your system installed."""
    release = os.uname().release
    folder = f"{MODULES}/{release}"
    if not os.path.isdir(folder):
        return []
    known = set()
    for path, _, files in os.walk(folder):
        known |= {re.sub(r"\.ko(?:\.\w+)?$", "", f).replace("-", "_") for f in files if ".ko" in f}
    return sorted(n for n in (line.split()[0] for line in _read("/proc/modules").splitlines()) if n not in known) if known else []


def _listening() -> set[int]:
    ports = set()
    for table in ("tcp", "tcp6"):
        for line in _read(f"/proc/net/{table}").splitlines()[1:]:
            ports.add(int(line.split()[1].rsplit(":", 1)[1], 16))
    return ports


def hidden_ports() -> list[int]:
    """Ports that are taken and answer, although no program is listed as using them."""
    before, taken = _listening(), []
    for port in range(1, 65536):
        if port in before:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("0.0.0.0", port))
            except OSError as exc:
                if exc.errno == errno.EADDRINUSE:
                    taken.append(port)
    after, hidden = _listening(), []
    for port in taken:
        if port in after:
            continue
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
        except OSError:
            continue
        if port not in _listening():
            hidden.append(port)
    return hidden


def preloaded() -> list[str]:
    """Libraries forced into every program. Hardly any honest software does this."""
    return [line.strip() for line in _read("/etc/ld.so.preload").replace(":", "\n").splitlines() if line.strip() and not line.startswith("#")]


def quick(cfg, store, emit) -> int:
    """The checks that take seconds. Run every hour."""
    found = {}
    for pid in hidden_programs():
        found[f"program {_status(pid).get('Name', pid)}"] = ("A program is hiding itself", {
            "pid": pid, "name": redact(_status(pid).get("Name", "unknown"), 60)}, "critical")
    for pid in covered_programs():
        found[f"covered {pid}"] = ("A program is hiding itself behind an empty folder", {"pid": pid, "look": f"sudo umount /proc/{pid}; ps -fp {pid}"}, "critical")
    for name in hidden_modules():
        found[f"module {name}"] = (f"A kernel module is hiding itself: {name}", {"module": name}, "critical")
    for port in hidden_ports():
        found[f"port {port}"] = (f"Something is listening on port {port} and hiding it", {"port": port}, "critical")
    for name in preloaded():
        found[f"preload {name}"] = (f"A library is forced into every program: {name}", {"library": redact(name, 200), "file": "/etc/ld.so.preload"}, "critical")
    for name in foreign_modules():
        found[f"foreign {name}"] = (f"Kernel module {name} did not come from your system", {
            "module": name, "note": "Some hardware and VPN drivers cause this too."}, "medium")
    for key, (title, detail, severity) in new_only(store, "rootkit_quick", found).items():
        emit(Event("rootkit", "rootkit" if severity == "critical" else "odd-module", title, severity, subject=key, detail={
            **detail, **({"advice": "Do not trust this server any more. Copy your data off it and set up a new one."} if severity == "critical" else {})}))
    return len(found)


def changed_tools() -> list[str] | None:
    """Programs that differ from what the system's packages installed."""
    if not shutil.which("dpkg"):
        return None
    from .hostwatch import _low_priority
    out = _low_priority(["dpkg", "--verify"], 1800).stdout
    return sorted(m[1] for m in re.finditer(r"^\?\?5\S*\s+(/(?:usr/)?(?:local/)?(?:s?bin|lib\S*)/\S+)$", out, re.M))


def root_programs() -> list[str]:
    """Programs that run as root no matter who starts them."""
    from .hostwatch import _low_priority
    out = _low_priority(["find", "/", "-xdev", "(", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/var/lib/docker", "-o", "-path",
                         "/var/lib/containerd", "-o", "-path", "/snap", ")", "-prune", "-o", "-type", "f", "-perm", "-4000", "-user", "root", "-print0"], 1800).stdout
    return sorted(p for p in out.split("\0") if p)


def scan(cfg, store, emit) -> str:
    """Everything, including the slow checks. Run once a day."""
    n = quick(cfg, store, emit)
    tools = changed_tools()
    for path in new_only(store, "changed_tools", {t: t for t in tools or []}):
        emit(Event("rootkit", "rootkit", f"A system program was replaced: {path}", "critical", subject=path, detail={
            "path": path, "note": "It differs from the original package. If you did not change it, someone else did.",
            "check": f"dpkg -S {path}"}))
    known = store.get("root_programs")
    programs = root_programs()
    store.set("root_programs", programs)
    odd = [p for p in programs if (p.startswith(ROOT_RIGHTS_ODD) if known is None else p not in known)]
    for path in odd:
        emit(Event("rootkit", "root-program", f"New program that gives anyone root rights: {path}", "high", subject=path, detail={
            "path": path, "note": "Installing software can cause this. In a home, website or temporary folder it is almost always an attack."}))
    n += len(tools or []) + sum(p.startswith(ROOT_RIGHTS_ODD) for p in programs)
    return count(n, "suspicious thing") if n else "nothing hidden or replaced"
