"""The actions Guardian can take when the owner presses a button."""
from __future__ import annotations

import json
import os
import shutil
import signal
import stat
import time
from pathlib import Path

from . import containers
from .engine import Engine

MONTH = 30 * 86400


def describe(action: dict) -> str:
    return {"unblock": "Unblock", "block": "Block 30 days", "quarantine": "Quarantine file",
            "mute": "Ignore from now on", "kill": "Stop program", "resume": "Let it continue", "pause": "Pause container {name}",
            "unpause": "Resume container {name}", "close_port": "Close port {port}", "open_port": "Reopen port {port}",
            "lockdown": "Lock down {minutes} min", "unlock": "End lockdown"}[action["type"]].format(**action)[:60]


def undo(action: dict) -> dict | None:
    """The button to offer after an action worked."""
    kind = action["type"]
    if kind == "pause":
        return {**action, "type": "unpause"}
    if kind == "close_port":
        return {"type": "open_port", "port": action["port"]}
    return {"type": "unlock"} if kind == "lockdown" else None


def file_identity(path: str) -> dict | None:
    """Pin the exact file, so an approval given later cannot hit a different one."""
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    return {"type": "quarantine", "path": path, "dev": info.st_dev, "ino": info.st_ino}


def quarantine(action: dict, folder: Path) -> str:
    """Copy the file somewhere inert, then remove the original. Reversible: see the .json beside it."""
    path = action["path"]
    parent = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        name = os.path.basename(path)
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if (info.st_dev, info.st_ino) != (action["dev"], action["ino"]) or not stat.S_ISREG(info.st_mode):
                return f"{path} has changed since the alert, so nothing was moved. Check it by hand."
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            target = folder / f"{int(time.time())}-{info.st_ino}"
            with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o000), "wb") as copy:
                shutil.copyfileobj(source, copy)
                copy.flush()
                os.fsync(copy.fileno())
        Path(f"{target}.json").write_text(json.dumps(
            {"path": path, "mode": oct(info.st_mode), "uid": info.st_uid, "gid": info.st_gid, "moved": time.time()}))
        os.unlink(name, dir_fd=parent)
        return f"Moved {path} to {target}. Its original location is recorded in {target}.json."
    except FileNotFoundError:
        return f"{path} no longer exists."
    finally:
        os.close(parent)


def perform(action: dict, engine: Engine) -> str:
    kind = action["type"]
    if kind == "unblock":
        engine.unblock(action["ip"])
        return f"{action['ip']} is unblocked."
    if kind == "block":
        if engine.block(action["ip"], "blocked by the owner", by="owner", seconds=action.get("seconds", MONTH)):
            return f"{action['ip']} is blocked for {action.get('seconds', MONTH) // 86400} days."
        return f"{action['ip']} was not blocked: it is on the never-block list, or the firewall refused."
    if kind == "quarantine":
        return quarantine(action, engine.cfg.quarantine_dir)
    if kind == "kill":
        from .procwatch import stop_program
        return (f"{action['name']} (process {action['pid']}) is stopped." if stop_program(action)
                else f"{action['name']} (process {action['pid']}) is no longer running.")
    if kind == "resume":
        from .procwatch import signal_program
        return (f"{action['name']} (process {action['pid']}) is running again." if signal_program(action, signal.SIGCONT)
                else f"{action['name']} (process {action['pid']}) no longer exists.")
    if kind in ("pause", "unpause"):
        try:
            getattr(containers, kind)(action["container"])
        except containers.DockerError as exc:
            return f"Container {action['name']} was not changed. {exc}"
        return (f"Container {action['name']} is frozen. Nothing in it is lost. To resume it: docker unpause {action['name']}"
                if kind == "pause" else f"Container {action['name']} is running again.")
    if kind == "close_port":
        engine.close_port(action["port"])
        return (f"Port {action['port']} is closed to the outside. This server, its containers and your never-block "
                f"addresses can still use it. To undo: sudo guardian open-port {action['port']}")
    if kind == "open_port":
        engine.open_port(action["port"])
        return f"Port {action['port']} is open again."
    if kind == "lockdown":
        engine.lockdown(action["minutes"] * 60)
        return (f"Locked down for {action['minutes']} minutes. Your website is offline to visitors, and only addresses on "
                "the never-block list can connect. It ends by itself.")
    if kind == "unlock":
        engine.unlock()
        return "The lockdown has ended. Visitors can connect again."
    if kind == "mute":
        engine.store.mute(action["key"])
        return ("You will not be told about this again. It is still recorded. "
                f"To undo: sudo guardian unmute {action['incident']}")
    raise ValueError(f"unknown action {kind}")
