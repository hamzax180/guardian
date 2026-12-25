"""Finds npm and pip packages that are known to be malicious.

The list comes from the public OSV database and is kept on this server, so the names of your packages are never sent anywhere.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import os
import re
import sqlite3
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

from .config import Config
from .containers import Docker
from .events import Event, count, redact

log = logging.getLogger("guardian.packages")
SOURCE = os.environ.get("GUARDIAN_OSV", "https://osv-vulnerabilities.storage.googleapis.com")
ECOSYSTEMS = ("npm", "PyPI")
MAX_DOWNLOAD = 1_500_000_000
LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", ".package-lock.json", "requirements.txt",
         "poetry.lock", "Pipfile.lock", "uv.lock"}
IN_CONTAINERS = ("app", "usr/src", "srv", "var/www", "home", "opt", "code", "workspace", "usr/local/lib", "usr/lib/python3")
SKIP = {"proc", "sys", ".git", ".cache", "cache", "__pycache__", "overlay2", "containerd"}
# install scripts run the moment a package is installed; these do what an honest one has no need for
BAD_SCRIPT = re.compile(r"(?:curl|wget)\b[^|;&]{0,300}\|\s*(?:ba|z|da)?sh\b|/dev/tcp/|\bbase64\s+(?:-d|--decode)\b|\beval\s*\(\s*(?:atob|Buffer\.from)|"
                        r"\bnc\s+-\w*e|child_process.{0,120}https?://|(?:discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot)", re.I)


# --- the list ---
def _open(path: str) -> sqlite3.Connection:
    db = sqlite3.connect(path, timeout=60)
    db.execute("CREATE TABLE IF NOT EXISTS bad(eco TEXT, name TEXT, version TEXT, id TEXT, PRIMARY KEY(eco, name, version))")
    db.execute("CREATE TABLE IF NOT EXISTS state(eco TEXT PRIMARY KEY, newest TEXT)")
    return db


def _fetch(address: str):
    return urllib.request.urlopen(urllib.request.Request(address, headers={"User-Agent": "guardian-security"}), timeout=60)


def _name(eco: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name


def _add(db: sqlite3.Connection, eco: str, record: dict) -> None:
    number = str(record.get("id", ""))
    if not number.startswith("MAL-"):
        return
    for item in record.get("affected") or []:
        package = item.get("package") or {}
        if package.get("ecosystem") != eco:
            continue
        name = _name(eco, str(package.get("name", "")))
        db.execute("DELETE FROM bad WHERE eco=? AND name=? AND id=?", (eco, name, number))
        if record.get("withdrawn"):
            continue
        # every version is bad when a range starts at 0 and is never fixed; otherwise only the listed ones
        every = any(e.get("introduced") == "0" for r in item.get("ranges") or [] for e in r.get("events") or []) and not any(
            "fixed" in e or "last_affected" in e for r in item.get("ranges") or [] for e in r.get("events") or [])
        for version in ["*"] if every else item.get("versions") or []:
            db.execute("INSERT OR REPLACE INTO bad VALUES(?,?,?,?)", (eco, name, str(version), number))


def update(path: str) -> str:
    """The first time everything is downloaded (about 270 MB); after that only what is new. Runs as its own low-priority program."""
    db, new = _open(path), 0
    for eco in ECOSYSTEMS:
        row = db.execute("SELECT newest FROM state WHERE eco=?", (eco,)).fetchone()
        with _fetch(f"{SOURCE}/{eco}/modified_id.csv") as answer:
            rows = [r for r in csv.reader(io.TextIOWrapper(answer, "utf-8", "replace")) if len(r) >= 2 and r[1].startswith("MAL-")]
        newest = max((r[0] for r in rows), default="")
        todo = [r[1] for r in rows if row and r[0] > row[0]]
        if row and len(todo) < 3000:
            for number in todo:
                if re.fullmatch(r"MAL-[\w-]{1,40}", number):
                    with _fetch(f"{SOURCE}/{eco}/{number}.json") as answer:
                        _add(db, eco, json.load(answer))
                    new += 1
        else:
            with tempfile.TemporaryFile(dir=os.path.dirname(path) or ".") as whole:
                with _fetch(f"{SOURCE}/{eco}/all.zip") as answer:
                    while block := answer.read(1 << 20):
                        whole.write(block)
                        if whole.tell() > MAX_DOWNLOAD:
                            raise OSError("the list is far larger than expected")
                with zipfile.ZipFile(whole) as archive:
                    for info in archive.infolist():
                        if info.filename.startswith("MAL-") and info.file_size < 5_000_000:
                            _add(db, eco, json.loads(archive.read(info)))
                            new += 1
        db.execute("INSERT OR REPLACE INTO state VALUES(?,?)", (eco, newest))
        db.commit()
    total = db.execute("SELECT COUNT(DISTINCT eco || name) FROM bad").fetchone()[0]
    db.close()
    return f"{total} malicious packages known, {new} records read"


# --- what is installed ---
def read_lock(name: str, text: str) -> set[tuple[str, str, str]]:
    found = set()
    try:
        if name in ("package-lock.json", "npm-shrinkwrap.json", ".package-lock.json"):
            data = json.loads(text)
            for path, info in (data.get("packages") or {}).items():
                if "node_modules/" in path and isinstance(info, dict) and info.get("version"):
                    found.add(("npm", info.get("name") or path.rsplit("node_modules/", 1)[1], str(info["version"])))
            stack = [data.get("dependencies") or {}]
            while stack:
                for package, info in stack.pop().items():
                    if isinstance(info, dict) and info.get("version"):
                        found.add(("npm", package, str(info["version"])))
                        stack.append(info.get("dependencies") or {})
        elif name == "yarn.lock":
            for names, version in re.findall(r'^"?((?:@[^@/\s"]+/)?[^@\s"]+)@[^\n]*:\n\s+version:? "?([^"\s]+)', text, re.M):
                found.add(("npm", names, version))
        elif name == "pnpm-lock.yaml":
            for package, version in re.findall(r"^\s{2,}'?/?((?:@[\w.-]+/)?[\w.-]+)[@/](\d[\w.+-]*)[^\n]*:\s*$", text, re.M):
                found.add(("npm", package, version))
        elif name == "requirements.txt":
            for package, version in re.findall(r"^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:==\s*([\w.+!-]+))?", text, re.M):
                found.add(("PyPI", package, version))
        elif name in ("poetry.lock", "uv.lock"):
            for package, version in re.findall(r'^\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"', text, re.M):
                found.add(("PyPI", package, version))
        elif name == "Pipfile.lock":
            data = json.loads(text)
            for part in ("default", "develop"):
                for package, info in (data.get(part) or {}).items():
                    found.add(("PyPI", package, str((info or {}).get("version", "")).removeprefix("==")))
    except (ValueError, TypeError, AttributeError):
        log.debug("could not read a %s", name)
    return found


def installed(roots: list[str], limit: int = 400_000) -> dict[tuple[str, str, str], str]:
    """Every npm and pip package in these folders, from lock files and from what is really there -> where it was found."""
    found: dict[tuple[str, str, str], str] = {}
    looked = 0
    for root in roots:
        for folder, dirs, files in os.walk(root):
            looked += 1
            if looked > limit:
                return found
            base = os.path.basename(folder)
            if base == "site-packages" or base == "dist-packages":
                for name in dirs:
                    m = re.fullmatch(r"(.+?)-([^-]+)\.dist-info", name)
                    if m:
                        found.setdefault(("PyPI", m[1], m[2]), folder)
                dirs[:] = []
                continue
            if "/node_modules/" in folder + "/" and "package.json" in files and base != "node_modules":
                info = _read_json(os.path.join(folder, "package.json"))
                if isinstance(info.get("name"), str) and info.get("version"):
                    found.setdefault(("npm", info["name"], str(info["version"])), folder)
                    # only its own nested packages are interesting now, not its code
                dirs[:] = [d for d in dirs if d == "node_modules"]
                continue
            dirs[:] = [d for d in dirs if d not in SKIP]
            for name in files:
                if name in LOCKS:
                    path = os.path.join(folder, name)
                    try:
                        with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
                            text = f.read(60_000_000).decode("utf-8", "replace")
                    except OSError:
                        continue
                    for package in read_lock(name, text):
                        found.setdefault(package, path)
    return found


def _read_json(path: str) -> dict:
    try:
        with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
            data = json.loads(f.read(2_000_000))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def bad_scripts(packages: dict) -> dict[str, dict]:
    found = {}
    for (eco, name, version), where in packages.items():
        if eco != "npm" or os.path.basename(where) in LOCKS:
            continue
        scripts = _read_json(os.path.join(where, "package.json")).get("scripts")
        for step in ("preinstall", "install", "postinstall"):
            command = scripts.get(step) if isinstance(scripts, dict) else None
            if isinstance(command, str) and BAD_SCRIPT.search(command):
                found[f"{name} {version}"] = {"package": name, "version": version, "folder": where, "runs_when_installed": redact(command, 200)}
    return found


def scan(cfg: Config, store, emit, docker: Docker | None = None) -> str:
    from .hostwatch import _low_priority
    from .leaks import new_only
    path = str(Path(cfg.state_dir) / "packages.db")
    places = {"this server": [p for p in dict.fromkeys((*cfg.web_roots, "/home", "/srv", "/opt", "/root", "/usr/local/lib", "/usr/local/lib/node_modules"))
                              if os.path.isdir(p)]}
    for c in (docker or Docker(cfg.docker)).running():
        if c.pid:
            places[f"container {c.name}"] = [p for part in IN_CONTAINERS if os.path.isdir(p := f"/proc/{c.pid}/root/{part}")]
    packages = {place: installed(roots) for place, roots in places.items()}
    total = sum(map(len, packages.values()))
    if not total:
        return "not used here"
    problem = ""
    if time.time() - store.get("packages_updated", 0) > 72000:
        done = _low_priority([sys.executable, "-m", "guardian.packages", path], 3600)
        if done.returncode == 0:
            store.set("packages_updated", time.time())
            log.info("%s", done.stdout.strip())
        else:
            problem = ", the list could not be updated"
            log.warning("package list: %s", done.stderr.strip()[-300:])
    if not os.path.exists(path) or not store.get("packages_updated", 0):
        return "failed: the list of malicious packages could not be downloaded"
    bad, scripts = {}, {}
    db = _open(path)
    try:
        for place, found in packages.items():
            for (eco, name, version), where in found.items():
                row = db.execute("SELECT id FROM bad WHERE eco=? AND name=? AND version IN ('*', ?)", (eco, _name(eco, name), version)).fetchone()
                if row:
                    bad[f"{place}: {eco} {name} {version}"] = {"package": name, "version": version, "from": eco, "place": place,
                                                              "found_in": re.sub(r"^/proc/\d+/root", "", where), "record": f"https://osv.dev/vulnerability/{row[0]}"}
            scripts |= {f"{place}: {k}": {**v, "place": place} for k, v in bad_scripts(found).items()}
    finally:
        db.close()
    for key, detail in new_only(store, "bad_packages", bad).items():
        emit(Event("packages", "malware", f"Malicious package installed: {detail['package']} {detail['version']}", "critical", subject=key, detail={
            **detail, "advice": "Remove it, then change every password and key this server can read. It may already have sent them away."}))
    for key, detail in new_only(store, "bad_scripts", {k: v for k, v in scripts.items() if k not in bad}).items():
        emit(Event("packages", "bad-script", f"Package {detail['package']} runs a suspicious command when it is installed", "high", subject=key, detail=detail))
    n = len(bad) + len(scripts)
    return (count(n, "dangerous package") + f" among {total}" if n else f"nothing bad among {total} packages") + problem


if __name__ == "__main__":
    print(update(sys.argv[1]))
