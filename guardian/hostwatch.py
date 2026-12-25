"""Checks on the server itself: changed files, web shells, new open ports, stopped sensors, daily scans."""
from __future__ import annotations

import glob
import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable

from . import backups, content, packages, rootkit
from .config import Config
from .containers import Docker
from .events import Event, count, redact
from .filewatch import check_container_code
from .responder import file_identity
from .store import Store

log = logging.getLogger("guardian.host")
Emit = Callable[[Event], None]

SENSORS = {"suricata": "suricata.service", "falco": "falco-modern-bpf.service", "crowdsec": "crowdsec.service",
           "web firewall (nginx)": "nginx.service", "web firewall (apache)": "apache2.service"}
# Databases and control ports that should never face the internet
PRIVATE_SERVICES = {3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch",
                    11211: "Memcached", 5984: "CouchDB", 1433: "SQL Server", 9042: "Cassandra", 8086: "InfluxDB",
                    2375: "Docker control", 2379: "etcd", 10250: "Kubernetes control", 5672: "RabbitMQ",
                    15672: "RabbitMQ admin", 8123: "ClickHouse"}
SKIP_DIRS = {"node_modules", ".git", "proc", "sys"}
BAD_TRIVY = {"0.69.4", "0.69.5", "0.69.6"}  # malicious releases, advisory GHSA-69fq-xp46-6x23


def signature(path: str) -> list | None:
    """Metadata only. The kernel updates ctime on every change and nothing can set it back,
    so there is no need to open secrets such as /etc/shadow."""
    try:
        s = os.lstat(path)
    except OSError:
        return None
    return [s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode, s.st_uid]


def check_files(cfg: Config, store: Store, emit: Emit) -> None:
    current = {p: s for pattern in cfg.watch_files for p in glob.glob(pattern) if (s := signature(p))}
    before = store.get("watched_files")
    store.set("watched_files", current)
    if before is None:
        return
    for path in sorted(set(current) | set(before)):
        old, new = before.get(path), current.get(path)
        if old == new:
            continue
        what = "created" if old is None else "deleted" if new is None else "changed"
        severe = path.endswith(("authorized_keys", "ld.so.preload")) or "/sudoers" in path or path == "/etc/passwd"
        emit(Event("files", "file-change", f"Security file {what}: {path}", "high" if severe else "medium",
                   subject=path, detail={"path": path, "change": what}))


def check_web_files(cfg: Config, store: Store, emit: Emit) -> None:
    """Read each new or modified script in the web folders once. filewatch.py sees most changes first; this also covers
    what was there before and what changed while Guardian was not running."""
    seen: dict = store.get("web_files", {})
    current, looked = {}, 0
    for root in cfg.web_roots:
        for folder, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in files:
                if not name.lower().endswith(content.PROGRAM + content.PAGE + (".htaccess",)):
                    continue
                path = os.path.join(folder, name)
                sig = signature(path)
                if not sig:
                    continue
                current[path] = sig
                if seen.get(path) == sig:
                    continue
                looked += 1
                try:
                    with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
                        data = f.read(2_000_000)
                except OSError:
                    continue
                found = content.suspicious(path, data)
                if found:
                    kind, title, severity, matched = found
                    emit(Event("files", kind, title, severity, subject=path, action=file_identity(path),
                               detail={"path": path, "matched": redact(matched.decode("utf-8", "replace"), 200)}))
    if looked or len(current) != len(seen):
        store.set("web_files", current)


def check_exposed(cfg: Config, store: Store, emit: Emit, docker: Docker, listening: dict[str, tuple[str, str]]) -> None:
    """Databases that other machines can reach. Docker opens published ports past ufw, which surprises people."""
    found: dict[int, tuple[str, str]] = {}
    for port, (address, program) in listening.items():
        if int(port) in PRIVATE_SERVICES and address in ("*", "0.0.0.0", "[::]", "::"):
            found[int(port)] = (PRIVATE_SERVICES[int(port)], program)
    for container in docker.running():
        for port, inner in container.public.items():
            if inner in PRIVATE_SERVICES:
                found[port] = (PRIVATE_SERVICES[inner], f"container {container.name}")
            elif port in found and found[port][1] == "docker-proxy":
                del found[port]  # another service that happens to use this number
    traps, closed = store.get("trap_ports", []), store.get("closed_ports", [])
    found = {p: v for p, v in found.items() if p not in traps and p not in closed}
    known = store.get("exposed", [])
    store.set("exposed", sorted(found))
    for port, (service, program) in found.items():
        if port not in known:
            emit(Event("ports", "exposed", f"{service} can be reached from the internet on port {port}", "high",
                       subject=str(port), action={"type": "close_port", "port": port},
                       detail={"port": port, "service": service, "program": redact(program, 60),
                               "note": "Bots try these ports all day. Unless your host's own firewall blocks it, close it, "
                                       "or publish it as 127.0.0.1:PORT:PORT in Docker."}))


def check_containers(store: Store, emit: Emit, docker: Docker) -> None:
    """Containers that hand over the whole server to anyone who breaks into them."""
    known, risky = store.get("risky_containers", []), []
    for c in docker.running():
        why = [text for on, text in ((c.privileged, "it runs privileged"),
                                     (c.docker_socket, "it can control Docker (docker.sock is mounted in it)")) if on]
        if why and c.is_front:
            risky.append(c.name)
            if c.name not in known:
                emit(Event("docker", "risky-container", f"Breaking into container {c.name} would give away the whole server",
                           "medium", subject=c.name, detail={"container": c.name, "reasons": why}))
    store.set("risky_containers", sorted({*known, *risky}))


def check_ports(cfg: Config, store: Store, emit: Emit, docker: Docker) -> None:
    proc = subprocess.run(["ss", "-Hlntp"], capture_output=True, text=True, timeout=20)
    if proc.returncode:
        return
    ports, listening, traps = {}, {}, {str(p) for p in store.get("trap_ports", [])}
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        address, _, port = parts[3].rpartition(":")
        if address.strip("[]").split("%")[0].startswith("127.") or address in ("[::1]", "::1"):
            continue
        if port in traps or f"pid={os.getpid()}," in line:  # Guardian's own traps
            continue
        name = re.search(r'\(\("([^"]+)"', line)
        ports[port] = name[1] if name else "unknown"
        listening[port] = (address.split("%")[0], ports[port])
    check_exposed(cfg, store, emit, docker, listening)
    before = store.get("open_ports")
    store.set("open_ports", {**(before or {}), **ports})
    if before is None:
        return
    for port in sorted(set(ports) - set(before), key=int):
        emit(Event("ports", "new-port", f"New open port {port} ({redact(ports[port], 40)})", "medium",
                   subject=port, detail={"port": port, "program": redact(ports[port], 60)}))


def sensor_states() -> dict[str, str]:
    """Installed and enabled sensors with their current state."""
    states = {}
    for name, unit in SENSORS.items():
        if name.startswith("web firewall") and not Path("/etc/guardian/waf").exists():
            continue
        enabled = subprocess.run(["systemctl", "is-enabled", unit], capture_output=True, text=True, timeout=15)
        if enabled.stdout.strip() in ("enabled", "enabled-runtime", "generated"):
            active = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=15)
            states[name] = active.stdout.strip()
    return states


def check_sensors(store: Store, emit: Emit) -> None:
    before, now = store.get("sensors", {}), sensor_states()
    failing: dict = store.get("sensors_failing", {})
    for name, state in now.items():
        if state == "active":
            failing.pop(name, None)
        else:
            failing[name] = failing.get(name, 0) + 1
            if failing[name] == 2 and before.get(name):  # two checks in a row, so a restart is not an alarm
                emit(Event("health", "sensor-down", f"Protection stopped: {name}", "high", subject=name,
                           detail={"state": state}))
    store.set("sensors", now)
    store.set("sensors_failing", failing)


# --- daily scans ---
def _low_priority(command: list[str], timeout: int, **env) -> subprocess.CompletedProcess:
    return subprocess.run(["nice", "-n", "19", "ionice", "-c", "3", *command], capture_output=True, text=True,
                          errors="replace", timeout=timeout,
                          env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent), **env})


def scan_malware(cfg: Config, store: Store, emit: Emit) -> str:
    if not shutil.which("clamscan"):
        return "not installed"
    paths = [p for p in cfg.clamav_paths if os.path.isdir(p)]
    proc = _low_priority(["clamscan", "-r", "--infected", "--no-summary", "--max-filesize=50M",
                          "--max-scansize=200M", "--cross-fs=no", *paths], 4 * 3600)
    if proc.returncode > 1:
        return f"failed: {proc.stderr.strip().splitlines()[-1][:150] if proc.stderr.strip() else proc.returncode}"
    found = re.findall(r"^(/.+): (\S+) FOUND$", proc.stdout, re.M)
    for path, name in found[:50]:
        emit(Event("clamav", "malware", f"Malware found: {path}", "critical", subject=path,
                   detail={"path": path, "malware": name}, action=file_identity(path)))
    return count(len(found), "infected file")


def scan_packages(cfg: Config, store: Store, emit: Emit) -> str:
    if not shutil.which("trivy"):
        return "not installed"
    version = json.loads(_low_priority(["trivy", "version", "-f", "json"], 60).stdout or "{}").get("Version", "")
    if version in BAD_TRIVY:
        emit(Event("trivy", "bad-tool", f"Trivy {version} is a known malicious release - remove it now", "critical",
                   subject=version))
        return f"refused to run malicious version {version}"
    cache = str(Path(cfg.state_dir) / "trivy")
    proc = _low_priority(["trivy", "rootfs", "--scanners", "vuln", "--severity", "HIGH,CRITICAL", "--ignore-unfixed",
                          "--skip-dirs", "/var/lib/docker,/var/lib/containerd,/proc,/sys", "--format", "json",
                          "--quiet", "--timeout", "30m", "/"], 3600, TRIVY_CACHE_DIR=cache)
    if proc.returncode:
        return f"failed: {proc.stderr.strip()[-150:]}"
    holes = {}
    for result in json.loads(proc.stdout or "{}").get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            holes[f"{v['VulnerabilityID']} {v['PkgName']}"] = [v["Severity"], v.get("FixedVersion", "")]
    known = store.get("known_holes")
    store.set("known_holes", sorted(holes))
    new = {k: v for k, v in holes.items() if k not in (known or [])}
    if new:
        worst = any(v[0] == "CRITICAL" for v in new.values())
        emit(Event("trivy", "outdated", count(len(new), "security update") + " waiting to be installed",
                   "high" if worst else "medium", subject="packages",
                   detail={"packages": [f"{k} ({v[0].lower()}, fixed in {v[1]})" for k, v in sorted(
                       new.items(), key=lambda i: i[1][0])][:25]}))
    return count(len(holes), "known hole") + " with fixes available"


def scan_settings(cfg: Config, store: Store, emit: Emit) -> str:
    if not shutil.which("lynis"):
        return "not installed"
    report = Path(cfg.state_dir) / "lynis-report.dat"
    _low_priority(["lynis", "audit", "system", "--cronjob", "--quiet", "--report-file", str(report),
                   "--logfile", str(Path(cfg.state_dir) / "lynis.log")], 1800)
    if not report.exists():
        return "failed: no report written"
    text = report.read_text(errors="replace")
    warnings = sorted({w.split("|")[1] for w in re.findall(r"^warning\[\]=(.+)$", text, re.M) if "|" in w})
    index = re.search(r"^hardening_index=(\d+)", text, re.M)
    new = [w for w in warnings if w not in store.get("known_warnings", [])]
    store.set("known_warnings", warnings)
    if new:
        emit(Event("lynis", "settings", f"{len(new)} weak security settings found", "medium", subject="lynis",
                   detail={"warnings": [redact(w, 150) for w in new][:15]}))
    return f"hardening score {index[1] if index else '?'}/100, " + count(len(warnings), "warning")


def scan_images(cfg: Config, store: Store, emit: Emit) -> str:
    """The same check as for packages, inside the images your containers run from."""
    images = sorted({c.image for c in Docker(cfg.docker).running()})
    if not images:
        return "no containers"
    if not shutil.which("trivy"):
        return "not installed"
    known, now, failed = store.get("known_image_holes", {}), {}, 0
    for image in images[:40]:
        proc = _low_priority(["trivy", "image", "--scanners", "vuln", "--severity", "CRITICAL", "--ignore-unfixed",
                              "--image-src", "docker", "--format", "json", "--quiet", "--timeout", "15m", "--", image], 1200,
                             TRIVY_CACHE_DIR=str(Path(cfg.state_dir) / "trivy"))
        if proc.returncode:
            failed += 1
            continue
        now[image] = sorted({f"{v['VulnerabilityID']} {v['PkgName']}" for r in json.loads(proc.stdout or "{}").get("Results") or []
                             for v in r.get("Vulnerabilities") or []})
        new = [h for h in now[image] if h not in known.get(image, [])]
        if new:
            emit(Event("trivy", "outdated", f"Container image {image} has {count(len(new), 'critical hole')} with fixes available", "medium",
                       subject=f"image:{image}", detail={"image": image, "holes": new[:20],
                                                         "note": "Pull or rebuild the image, then start the container again."}))
    store.set("known_image_holes", now)
    return count(sum(map(len, now.values())), "critical hole") + " in " + count(len(now), "image") + (f", {failed} could not be read" if failed else "")


def scan_bad_packages(cfg: Config, store: Store, emit: Emit) -> str:
    return packages.scan(cfg, store, emit) if cfg.check_packages else "not switched on"


SCANS = {"backups": backups.scan, "rootkits": rootkit.scan, "malicious packages": scan_bad_packages, "malware": scan_malware,
         "packages": scan_packages, "containers": scan_images, "settings": scan_settings}


def run_scans(cfg: Config, store: Store, emit: Emit, more: dict | None = None) -> dict[str, str]:
    store.set("scanning", True)  # so our own scanners do not set off our own traps
    try:
        return _run_scans(cfg, store, emit, {**(more or {}), **SCANS})
    finally:
        store.set("scanning", False)


def _run_scans(cfg: Config, store: Store, emit: Emit, scans: dict) -> dict[str, str]:
    results = {}
    for name, scan in scans.items():
        try:
            results[name] = scan(cfg, store, emit)
        except Exception as exc:  # one broken scan must not stop the others
            results[name] = f"failed: {type(exc).__name__}"
            log.exception("%s scan failed", name)
        log.info("%s scan: %s", name, results[name])
    store.set("scans", {"at": time.time(), "results": results})
    return results


def watch_host(cfg: Config, store: Store, emit: Emit, docker: Docker, stop: threading.Event) -> None:
    while not stop.is_set():
        for check in (lambda: check_files(cfg, store, emit), lambda: check_web_files(cfg, store, emit),
                      lambda: check_ports(cfg, store, emit, docker), lambda: check_sensors(store, emit),
                      lambda: check_containers(store, emit, docker), lambda: check_container_code(cfg, store, emit, docker)):
            try:
                check()
            except Exception:
                log.exception("host check failed")
        stop.wait(cfg.file_check_interval)


def hourly(cfg: Config, store: Store, emit: Emit, stop: threading.Event) -> None:
    """Checks that are worth more than once a day, but too heavy for every few minutes."""
    stop.wait(120)
    while not stop.is_set():
        for name, check in (("rootkit", lambda: rootkit.quick(cfg, store, emit)),
                            ("package", lambda: cfg.check_packages and packages.scan(cfg, store, emit))):
            try:
                check()
            except Exception:
                log.exception("the hourly %s check failed", name)
        stop.wait(3600)


def daily_scans(cfg: Config, store: Store, emit: Emit, stop: threading.Event, more: dict | None = None) -> None:
    while not stop.is_set():
        now = time.localtime()
        today = time.strftime("%Y-%m-%d", now)
        asked = store.get("scan_now", False)
        if asked or (now.tm_hour == cfg.daily_scan_hour and store.get("scan_day") != today):
            store.set("scan_now", False)
            store.set("scan_day", today)
            run_scans(cfg, store, emit, more)
        stop.wait(5)
