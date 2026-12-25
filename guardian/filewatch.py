"""Sees every file that is written, together with the program that wrote it.

Used for two things: ransomware, which is frozen within its first files, and changes to your website.
The kernel's fanotify gives the program; watching from outside could only guess it.
"""
from __future__ import annotations

import ctypes
import logging
import os
import pwd
import re
import select
import signal
import struct
import subprocess
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field

from . import content
from .config import Config
from .containers import Docker, DockerError, call
from .engine import Engine
from .events import Event, redact
from .procwatch import _program, _stat, signal_program

log = logging.getLogger("guardian.files")
CLOSE_WRITE, DELETE, EXEC = 0x8, 0x200, 0x1000
SCRAMBLED_FILES, SCRAMBLED_SECONDS = 10, 120
DELETED_FILES, DELETED_SECONDS = 100, 60
QUIET = 30           # a deploy changes many files; it is reported once, when it is over
SKIP = re.compile(r"/(?:node_modules|\.git|\.cache|cache|\.next|\.nuxt|tmp|temp|sessions?|logs?|__pycache__|\.venv|venv|vendor|\.npm)/", re.I)
# never frozen: stopping these would take the server down or lock the owner out
NEVER_FREEZE = {"systemd", "init", "sshd", "sshd-session", "dockerd", "containerd", "containerd-shim", "cron", "crond", "guardian",
                "login", "tini", "dumb-init", "s6-svscan", "supervisord", "runc"}
WEB_USERS = {"www-data", "nginx", "apache", "http", "caddy", "wwwrun", "nobody"}
WEB_PROGRAMS = {"php-fpm", "apache2", "httpd", "nginx", "caddy"}


@dataclass
class Touch:
    at: float
    path: str
    chain: list[tuple[int, int, str]] = field(default_factory=list)  # the program, its parent, and so on


def ancestry(pid: int) -> list[tuple[int, int, str]]:
    """The program and up to five parents. Works for a moment after a program has ended, too."""
    chain = []
    while pid > 1 and len(chain) < 6:
        stat = _stat(pid)
        if not stat:
            break
        chain.append((pid, stat[2], stat[0]))
        pid = stat[1]
    return chain


def culprit(touches: list[Touch]) -> tuple[int, int, str] | None:
    """The closest program that all this comes from. Some ransomware starts a new helper for every file."""
    known = [t.chain for t in touches if t.chain]
    if len(known) < 3:
        return None
    seen, depth = Counter(), Counter()
    for chain in known:
        for level, one in enumerate(chain):
            seen[one] += 1
            depth[one] += level
    common = [one for one, n in seen.items() if n >= max(3, 0.6 * len(known))]
    for one in sorted(common, key=lambda o: depth[o] / seen[o]):
        if one[2] in NEVER_FREEZE or one[0] in (1, os.getpid(), os.getppid()):
            return None  # everything above it matters even more
        return one
    return None


class Kernel:
    """The few fanotify calls needed, because Python has none."""

    def __init__(self):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]

    def group(self, with_names: bool) -> int:
        handle = self.libc.fanotify_init(0x1 | 0x2 | (0xC00 if with_names else 0), os.O_RDONLY | os.O_CLOEXEC | 0o100000 | 0o1000000)
        if handle < 0:
            raise OSError(ctypes.get_errno(), "watching files is not possible: " + os.strerror(ctypes.get_errno()))
        return handle

    def watch(self, handle: int, mask: int, path: str) -> bool:
        return self.libc.fanotify_mark(handle, 0x1 | 0x100, mask, -100, os.fsencode(path)) == 0

    def leave_alone(self, handle: int, path: str) -> None:
        """Never hand over this file. Closing any handle to a database drops the locks this program holds on it (that is how
        Linux works), and then the next program that opens the database would delete the journal that is still in use here."""
        if self.libc.fanotify_mark(handle, 0x1 | 0x20 | 0x40, CLOSE_WRITE | EXEC, -100, os.fsencode(path)) != 0:
            raise OSError(ctypes.get_errno(), f"cannot leave {path} out: " + os.strerror(ctypes.get_errno()))

    def path_here(self, fd: int, mount: int) -> str | None:
        """Where a file is on this server. A container's own name for it, such as /data/a.txt, means nothing outside."""
        buffer, mount_id = ctypes.create_string_buffer(struct.pack("Ii", 128, 0), 136), ctypes.c_int()
        if self.libc.name_to_handle_at(fd, b"", buffer, ctypes.byref(mount_id), 0x1000) != 0:
            return None
        return self.folder(mount, buffer.raw[:8 + struct.unpack_from("I", buffer)[0]])

    def folder(self, mount: int, raw: bytes) -> str | None:
        buffer = ctypes.create_string_buffer(raw, len(raw))
        fd = self.libc.open_by_handle_at(mount, buffer, os.O_RDONLY | 0o10000000)
        if fd < 0:
            return None
        try:
            return os.readlink(f"/proc/self/fd/{fd}")
        finally:
            os.close(fd)


def container_disks() -> set[str]:
    """The file systems that containers run from, whatever started them."""
    try:
        with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as f:
            lines = [line.split(" - ", 1) for line in f]
    except OSError:
        return set()
    return {left.split()[4] for left, right in (x for x in lines if len(x) == 2) if right.startswith("overlay ") and left.split()[4] != "/"}


class FileWatch:
    def __init__(self, cfg: Config, engine: Engine, emit, docker: Docker):
        self.cfg, self.engine, self.emit, self.docker = cfg, engine, emit, docker
        self.scrambled: deque[Touch] = deque(maxlen=2000)
        self.deleted: deque[Touch] = deque(maxlen=5000)
        self.notes: set[str] = set()
        self.frozen: set[tuple[int, int]] = set()
        self.started: dict[int, tuple] = {}  # programs that just started, because many are gone before their file is looked at
        self.told: dict[str, float] = {}
        self.changed: dict[str, dict] = {}
        self.first_change = self.last_change = 0.0

    def roots(self) -> list[str]:
        return sorted({os.path.realpath(p) for p in (*self.cfg.protect_folders, *self.cfg.web_roots) if os.path.isdir(p)})

    def run(self, stop: threading.Event) -> None:
        kernel = Kernel()
        writes = kernel.group(False)
        deletes, mounts, places = None, {}, {}
        try:
            roots, web = self.roots(), tuple(os.path.realpath(p) + "/" for p in self.cfg.web_roots)
            devices = {}
            for root in roots:
                devices.setdefault(os.stat(root).st_dev, root)
            for own in (f"{self.engine.store.path}{end}" for end in ("", "-wal", "-shm")):
                if os.path.exists(own):  # before anything is watched
                    kernel.leave_alone(writes, own)
            watched = [root for root in devices.values() if kernel.watch(writes, CLOSE_WRITE, root)]
            if roots and not watched:
                raise OSError("this disk type cannot be watched")
            for folder in {os.stat(p).st_dev: p for p in ("/usr/bin", "/usr/local/bin", "/tmp", *devices.values()) if os.path.isdir(p)}.values():
                kernel.watch(writes, EXEC, folder)
            for device, root in devices.items():
                places[device] = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            containers: set[str] = set()
            try:
                deletes = kernel.group(True)
                for root in devices.values():
                    if kernel.watch(deletes, DELETE, root):
                        mounts[root] = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            except OSError as exc:
                log.info("deletions are not watched: %s", exc)
            self.engine.store.set("filewatch", {"folders": roots, "deletions": len(mounts), "disks": len(devices)})
            log.info("watching files in %s; deletions on %d of %d disks", ", ".join(roots) or "no folder yet", len(mounts), len(devices))
            prefixes = tuple(r + "/" for r in roots)
            looked, checked = time.monotonic(), 0.0
            while not stop.is_set():
                ready, _, _ = select.select([writes] + ([deletes] if mounts else []), [], [], 1)
                if writes in ready:
                    self._writes(os.read(writes, 262144), prefixes, web, kernel, places)
                if deletes in ready:
                    self._deletes(os.read(deletes, 262144), kernel, mounts, prefixes)
                self._report_changes()
                if time.monotonic() - checked > 3:
                    checked, before, containers = time.monotonic(), containers, container_disks()
                    for disk in containers - before:
                        kernel.watch(writes, EXEC, disk)
                if time.monotonic() - looked > 300:
                    looked = time.monotonic()
                    if self.roots() != roots:
                        return  # a folder appeared: start again with it included
        finally:
            for handle in (writes, deletes, *mounts.values(), *places.values()):
                if handle is not None:
                    os.close(handle)

    def _writes(self, data: bytes, prefixes: tuple, web: tuple, kernel: Kernel, places: dict[int, int]) -> None:
        offset, own, events = 0, os.getpid(), []
        while offset + 24 <= len(data):
            length, _, _, _, mask, fd, pid = struct.unpack_from("=IBBHQii", data, offset)
            offset += length
            if mask & EXEC and (stat := _stat(pid)):  # first of all: it may be gone in a millisecond
                self.started.pop(pid, None)
                self.started[pid] = stat
            if fd >= 0:
                events.append((mask, fd, pid))
        while len(self.started) > 5000:
            del self.started[next(iter(self.started))]
        for mask, fd, pid in events:
            try:
                if mask & CLOSE_WRITE and pid != own:
                    path = os.readlink(f"/proc/self/fd/{fd}")
                    if not path.startswith(prefixes):
                        mount = places.get(os.fstat(fd).st_dev)
                        path = (kernel.path_here(fd, mount) if mount is not None else None) or ""
                    if path.startswith(prefixes) and not path.startswith("/opt/guardian/") and not path.endswith(" (deleted)"):
                        self.written(path, pid, fd, path.startswith(web))
            except OSError:
                pass
            finally:
                os.close(fd)

    def _deletes(self, data: bytes, kernel: Kernel, mounts: dict[str, int], prefixes: tuple) -> None:
        offset = 0
        while offset + 24 <= len(data):
            length, _, _, meta, mask, _, pid = struct.unpack_from("=IBBHQii", data, offset)
            record, offset = data[offset:offset + length], offset + length
            if len(record) < meta + 20 or pid == os.getpid():
                continue
            size = struct.unpack_from("=I", record, meta + 12)[0]
            name = os.fsdecode(record[meta + 20 + size:].split(b"\0")[0])
            if os.path.splitext(name)[1].lower() not in content.PRECIOUS:
                continue
            chain = self._chain(pid)
            for mount in mounts.values():
                folder = kernel.folder(mount, record[meta + 12:meta + 20 + size])
                if folder and (folder + "/").startswith(prefixes) and not SKIP.search(folder + "/"):
                    self.removed(f"{folder}/{name}", chain)
                if folder:
                    break

    def _chain(self, pid: int) -> list[tuple[int, int, str]]:
        chain = ancestry(pid)
        if not chain and pid in self.started:
            name, parent, began = self.started[pid][:3]
            chain = [(pid, began, name), *ancestry(parent)]
        return chain

    # --- ransomware ---
    def written(self, path: str, pid: int, fd: int, in_website: bool) -> None:
        name = os.path.basename(path)
        code = in_website and name.lower().endswith(content.SITE_CODE) and not SKIP.search(path)
        head = os.pread(fd, 1_000_000 if code else 4096, 0)
        if content.scrambled(name, head[:4096]):
            original = content.owner_encrypted(name)
            if not (original and os.path.exists(os.path.join(os.path.dirname(path), original))):
                self.scrambled.append(Touch(time.time(), path, self._chain(pid)))
                self._judge_scrambled()
                return
        elif content.RANSOM_NOTE.search(name):
            self.notes.add(path)
        if code:
            self.site_change(path, pid, head)

    @staticmethod
    def _recent(touches: deque, seconds: float) -> list[Touch]:
        newest = {t.path: t for t in touches if t.at > time.time() - seconds}
        return list(newest.values())

    def _judge_scrambled(self) -> None:
        recent = self._recent(self.scrambled, SCRAMBLED_SECONDS)
        if len(recent) + min(4, len(self.notes)) < SCRAMBLED_FILES:
            return
        by = culprit(recent)
        fresh = by is not None and by[:2] not in self.frozen
        if not fresh and time.time() - self.told.get("ransomware", 0) < 60:
            return
        detail = {"files_scrambled": len(recent), "examples": [t.path for t in recent[:6]]}
        if self.notes:
            detail["ransom_notes"] = sorted(self.notes)[:3]
        actions = self._stop(by, detail, freeze=self.cfg.auto_freeze) if fresh else []
        if not by:
            detail["stopped"] = "no, the program could not be identified. Consider a lockdown and unplugging backups."
        self.told["ransomware"] = time.time()
        self.emit(Event("filewatch", "ransomware", "Ransomware: a program is making your files unreadable", "critical",
                        subject=f"ransomware:{by[0]}" if by else "ransomware", detail=detail,
                        action=actions or [{"type": "lockdown", "minutes": self.cfg.lockdown_minutes}]))

    def _stop(self, by: tuple[int, int, str], detail: dict, freeze: bool) -> list[dict]:
        """Freezing is safe even when wrong: nothing is lost and the program can be resumed."""
        pid, started, name = by
        program = _program(pid)
        action = {"pid": pid, "started": started, "name": redact(name, 40)}
        detail["program"] = redact(" ".join(program.args) if program else name, 300)
        detail["user"] = owner_of(pid)
        container = self.docker.by_pid(pid)
        actions = [{"type": "kill", **action}]
        if freeze and signal_program(action, signal.SIGSTOP):
            self.frozen.add((pid, started))
            detail["stopped"] = "yes, Guardian froze the program. Nothing it had open is lost."
            actions.append({"type": "resume", **action})
        if container:
            detail["container"] = container.name
            actions.append({"type": "pause", "container": container.id, "name": container.name})
        return actions

    def removed(self, path: str, chain: list) -> None:
        self.deleted.append(Touch(time.time(), path, chain))
        recent = self._recent(self.deleted, DELETED_SECONDS)
        if len(recent) < DELETED_FILES or time.time() - self.told.get("deleting", 0) < 600:
            return
        self.told["deleting"] = time.time()
        by = culprit(recent)
        detail = {"files_deleted": len(recent), "examples": [t.path for t in recent[:6]]}
        # deleting many files is often on purpose, so this one is only reported
        actions = self._stop(by, detail, freeze=False) if by else None
        self.emit(Event("filewatch", "mass-delete", "Many files are being deleted at once", "high", subject="mass-delete",
                        detail=detail, action=actions))

    # --- the website ---
    def site_change(self, path: str, pid: int, data: bytes) -> None:
        chain = self._chain(pid)
        user = owner_of(pid) or next((u for c in chain if (u := owner_of(c[0]))), "")
        names = {re.sub(r"[\d.:].*$", "", c[2]) for c in chain}
        by_website = user in WEB_USERS or bool(names & WEB_PROGRAMS)
        found = content.suspicious(path, data)
        if not found and by_website and path.lower().endswith(content.PROGRAM) and content.UPLOADS.search(path):
            found = "upload-code", f"A program appeared in an upload folder: {path}", "high", data[:80]
        now = time.time()
        if found:
            from .responder import file_identity
            kind, title, severity, matched = found
            self.emit(Event("files", kind, title, severity, subject=path, action=file_identity(path), detail={
                "path": path, "matched": redact(matched.decode("utf-8", "replace"), 200),
                "written_by": chain[0][2] if chain else "a program that has ended", "user": user}))
        if not self.changed:
            self.first_change = now
        self.last_change = now
        self.changed[path] = {"by": chain[0][2] if chain else "", "user": user, "website": by_website}

    def _report_changes(self) -> None:
        now = time.time()
        if not self.changed or (now - self.last_change < QUIET and now - self.first_change < 300):
            return
        changed, self.changed = self.changed, {}
        itself = [p for p, c in changed.items() if c["website"]]
        detail = {"files_changed": len(changed), "examples": (itself or sorted(changed))[:8],
                  "written_by": sorted({c["by"] for c in changed.values() if c["by"]})[:5],
                  "user": sorted({c["user"] for c in changed.values() if c["user"]})[:5], "logged_in": logged_in()}
        if itself:
            detail["note"] = "The website changed its own code. Normal right after you update it or a plugin; otherwise not."
        self.emit(Event("files", "site-change", "The website changed its own code" if itself else "Website files were changed",
                        "medium" if itself else "low", subject="website" if itself else "deploy", detail=detail))


def owner_of(pid: int) -> str:
    try:
        uid = os.stat(f"/proc/{pid}").st_uid
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)
    except OSError:
        return ""


def logged_in() -> str:
    try:
        out = subprocess.run(["who"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    return redact("; ".join(" ".join(line.split()) for line in out.splitlines()[:5]), 300) or "nobody"


def check_container_code(cfg: Config, store, emit, docker: Docker) -> None:
    """Website code inside containers. It normally never changes while the container runs."""
    before, now = store.get("container_code", {}), {}
    for c in docker.running():
        try:
            changes = call("GET", f"/containers/{c.id}/changes") or []
        except DockerError:
            if c.id in before:
                now[c.id] = before[c.id]
            continue
        code, new = {}, []
        for change in changes:
            path = str(change.get("Path", ""))
            if change.get("Kind") == 2 or not path.lower().endswith(content.SITE_CODE) or SKIP.search(path):
                continue
            inside = f"/proc/{c.pid}/root{path}"
            try:
                s = os.stat(inside)
                code[path] = [s.st_size, s.st_mtime_ns]
                if before.get(c.id, {}).get(path) == code[path]:
                    continue
                with open(os.open(inside, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
                    found = content.suspicious(path, f.read(1_000_000))
            except OSError:
                continue
            if found:
                kind, title, severity, matched = found
                emit(Event("files", kind, f"{title} in container {c.name}"[:200], severity, subject=f"{c.name}:{path}", detail={
                    "container": c.name, "path": path, "matched": redact(matched.decode("utf-8", "replace"), 200)},
                    action={"type": "pause", "container": c.id, "name": c.name}))
            new.append(path)
        now[c.id] = code
        if new and c.id in before:  # what a container writes while starting is its own business
            emit(Event("files", "site-change", f"Code was changed inside the running container {c.name}", "medium",
                       subject=f"container:{c.name}", detail={"container": c.name, "files_changed": len(new), "examples": new[:8],
                                                              "note": "Containers are normally replaced, not edited."}))
    if now != before:
        store.set("container_code", now)
