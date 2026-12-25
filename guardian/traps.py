"""Traps: ports and files that nobody has an honest reason to touch."""
from __future__ import annotations

import ctypes
import logging
import os
import re
import selectors
import socket
import struct
import subprocess
import threading
import time
from typing import Callable

from .config import Config
from .events import Event, clean_ip, redact
from .store import Store

log = logging.getLogger("guardian.traps")
Emit = Callable[[Event], None]
SERVICES = {23: "Telnet", 2323: "Telnet", 1433: "SQL Server", 3389: "Remote Desktop", 5555: "Android debugging",
            5900: "VNC", 445: "Windows file sharing", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
            27017: "MongoDB", 9200: "Elasticsearch"}
DECOY = """Server access - do not share

db admin      dbadmin / Harbor-Falcon-2291
backup login  backup  / tk7-Meadow-Quartz
panel         https://10.20.30.40:8443  root / Lantern!55-Oak
"""
IN_ACCESS, IN_OPEN = 0x1, 0x20


# --- ports ---
def watch_ports(cfg: Config, store: Store, emit: Emit, stop: threading.Event) -> None:
    """Pretend to be services this server does not run. A completed connection proves the address is real,
    so one touch is enough to block it. Nothing is read from the visitor and nothing is answered."""
    selector, open_ports = selectors.DefaultSelector(), []
    try:
        for port in cfg.trap_ports:
            listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            try:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("::", port))
                listener.listen(64)
                listener.setblocking(False)
            except OSError as exc:  # a real service lives there
                log.info("no trap on port %d: %s", port, exc.strerror)
                listener.close()
                continue
            selector.register(listener, selectors.EVENT_READ, port)
            open_ports.append(port)
        store.set("trap_ports", open_ports)
        log.info("traps are open on ports %s", open_ports or "none")
        while not stop.is_set():
            for key, _ in selector.select(timeout=1):
                try:
                    connection, address = key.fileobj.accept()
                except OSError:
                    continue
                connection.close()
                ip = clean_ip(address[0])
                if ip:
                    name = SERVICES.get(key.data, "service")
                    emit(Event("trap", "trap", f"Touched a trap: fake {name} on port {key.data}", "low", 100, ip,
                               detail={"port": key.data, "pretends_to_be": name}))
    finally:
        for key in list(selector.get_map().values()):
            key.fileobj.close()
        selector.close()


# --- files ---
def place_decoys(cfg: Config, store: Store) -> list[str]:
    """Create the bait. A file that already exists and is not ours is never touched."""
    ours = store.get("decoys", [])
    ready = []
    for path in cfg.decoy_files:
        if not os.path.lexists(path):
            try:
                with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
                    f.write(DECOY)
            except OSError as exc:
                log.warning("could not create the decoy file %s: %s", path, exc.strerror)
                continue
            ours = sorted({*ours, path})
        if path in ours:
            ready.append(path)
    store.set("decoys", ours)
    return ready


def remove_decoys(store: Store) -> list[str]:
    removed = []
    for path in store.get("decoys", []):
        try:
            with open(path) as f:
                if f.read() != DECOY:
                    continue  # someone put real content in it
            os.unlink(path)
            removed.append(path)
        except OSError:
            continue
    store.set("decoys", [])
    return removed


def _who_is_here(path: str) -> dict:
    """Best effort: a quick reader may already be gone."""
    found = {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        if int(pid) == os.getpid():
            continue
        try:
            if any(os.readlink(f"/proc/{pid}/fd/{fd}") == path for fd in os.listdir(f"/proc/{pid}/fd")):
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    found["program"] = redact(f.read(400).replace(b"\0", b" ").decode("utf-8", "replace"), 200)
                break
        except OSError:
            continue
    try:
        who = subprocess.run(["who"], capture_output=True, text=True, timeout=5).stdout
        found["logged_in"] = redact("; ".join(re.sub(r"\s+", " ", w) for w in who.splitlines()[:8]), 400) or "nobody"
    except (OSError, subprocess.TimeoutExpired):
        pass
    return found


def watch_decoys(cfg: Config, store: Store, emit: Emit, stop: threading.Event) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    handle = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if handle < 0:
        raise OSError(ctypes.get_errno(), "inotify is not available")
    try:
        watched: dict[int, str] = {}
        last: dict[str, float] = {}
        next_check = 0.0
        while not stop.is_set():
            if time.monotonic() > next_check:  # put a deleted decoy back
                next_check = time.monotonic() + 60
                for path in place_decoys(cfg, store):
                    if path not in watched.values():
                        number = libc.inotify_add_watch(handle, os.fsencode(path), IN_ACCESS | IN_OPEN)
                        if number >= 0:
                            watched[number] = path
            try:
                data = os.read(handle, 65536)
            except BlockingIOError:
                stop.wait(1)
                continue
            offset, touched = 0, set()
            while offset + 16 <= len(data):
                number, mask, _, length = struct.unpack_from("iIII", data, offset)
                offset += 16 + length
                if mask & 0x8000:  # the kernel dropped this watch because the file is gone
                    watched.pop(number, None)
                    next_check = 0.0
                elif number in watched:
                    touched.add(watched[number])
            for path in touched:
                if store.get("scanning", False) or time.monotonic() - last.get(path, -1e9) < 60:
                    continue
                last[path] = time.monotonic()
                emit(Event("trap", "decoy", f"Someone opened the decoy password file {path}", "high", subject=path,
                           detail={"path": path, **_who_is_here(path),
                                   "note": "The passwords in it are fake. A backup program can also cause this."}))
    finally:
        os.close(handle)
