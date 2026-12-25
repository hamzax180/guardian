"""Checks that your backups are really being made. Guardian does not make them."""
from __future__ import annotations

import glob
import os
import shutil
import subprocess
import time

from . import content
from .config import Config
from .events import Event

DAY = 86400
TOOLS = ("restic", "borg", "borgmatic", "duplicity", "rsnapshot", "rclone", "duplicati-cli", "kopia", "autorestic")


def state(cfg: Config) -> dict:
    """{} when nothing is configured, otherwise the newest backup file and what is wrong with it."""
    if not cfg.backup_files:
        return {}
    files = []
    for pattern in cfg.backup_files:
        for path in glob.glob(pattern, recursive=True):
            try:
                info = os.stat(path)
            except OSError:
                continue
            if os.path.isfile(path):
                files.append((info.st_mtime, info.st_size, path))
    if not files:
        return {"problem": "no backup file was found", "looked_for": cfg.backup_files[:5]}
    files.sort(reverse=True)
    at, size, path = files[0]
    found = {"newest": path, "age_days": round((time.time() - at) / DAY, 1), "size_mb": round(size / 1e6, 1)}
    before = sorted(s for _, s, _ in files[1:8])
    if time.time() - at > cfg.backup_max_age_days * DAY:
        found["problem"] = f"the newest backup is {found['age_days']:.0f} days old"
    elif size < 100:
        found["problem"] = "the newest backup is empty"
    elif len(before) >= 3 and size < before[len(before) // 2] / 2:
        found["problem"] = "the newest backup is less than half the usual size"
    else:
        try:
            with open(path, "rb") as f:
                if content.scrambled(os.path.basename(path), f.read(4096)):
                    found["problem"] = "the newest backup cannot be read"
        except OSError:
            found["problem"] = "the newest backup cannot be opened"
    return found


def signs() -> list[str]:
    """Backup programs that appear to be set up here."""
    found = [t for t in TOOLS if shutil.which(t)]
    try:
        text = subprocess.run(["systemctl", "list-timers", "--all", "--no-legend"], capture_output=True, text=True, timeout=15).stdout
    except (OSError, subprocess.TimeoutExpired):
        text = ""
    for path in glob.glob("/etc/cron*/*") + glob.glob("/var/spool/cron/crontabs/*") + ["/etc/crontab"]:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text += "\n".join(line for line in f.read(100_000).splitlines() if not line.lstrip().startswith("#"))
        except OSError:
            continue
    text = text.replace("dpkg-db-backup", "").lower()  # part of Debian itself, only for its package list
    return found + [w for w in ("backup", "pg_dump", "mysqldump", "mongodump", "snapshot") if w in text]


def scan(cfg: Config, store, emit) -> str:
    found = state(cfg)
    store.set("backups", found)
    if not found:
        have = signs()
        if not have and not store.get("backups_told", False):
            store.set("backups_told", True)
            emit(Event("backups", "no-backup", "No backups were found on this server", "medium", subject="backups", detail={
                "why_it_matters": "After ransomware or a broken disk, a backup in another place is the only way back.",
                "next": "Set up a backup that is stored somewhere else. If you have one already, for example at your hosting company, ignore this."}))
        return f"not checked: tell Guardian where they are (found: {', '.join(have[:3])})" if have else "failed: no backups found"
    problem = found.get("problem")
    if problem and store.get("backup_problem") != problem.split(" is ")[0]:
        emit(Event("backups", "backup-problem", f"Backups are not working: {problem}", "high", subject="backups", detail=found))
    store.set("backup_problem", problem.split(" is ")[0] if problem else None)
    return f"failed: {problem}" if problem else f"working, newest is {found['age_days']} days old"
