"""What runs in Docker on this server. Talks to Docker's own socket, so no extra package is needed."""
from __future__ import annotations

import http.client
import json
import logging
import os
import re
import socket
import threading
import time
from dataclasses import dataclass, field

log = logging.getLogger("guardian.docker")
SOCKET = os.environ.get("GUARDIAN_DOCKER_SOCKET", "/run/docker.sock")
_CGROUP = re.compile(r"(?:docker[-/]|cri-containerd-|libpod-)([0-9a-f]{64})")


class DockerError(RuntimeError):
    pass


class _UnixConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCKET)


def call(method: str, path: str):
    connection = _UnixConnection("docker", timeout=20)
    try:
        connection.request(method, path)
        response = connection.getresponse()
        body = response.read()
    except (OSError, http.client.HTTPException) as exc:
        raise DockerError(f"Docker did not answer: {exc}") from exc
    finally:
        connection.close()
    if response.status >= 400:
        raise DockerError(f"Docker refused: {response.status} {body[:200].decode('utf-8', 'replace')}")
    return json.loads(body) if body else None


@dataclass
class Container:
    id: str
    name: str
    image: str
    log_path: str = ""
    pid: int = 0
    ports: list[int] = field(default_factory=list)  # every port it offers, also only to other containers
    log_driver: str = ""
    host_network: bool = False
    privileged: bool = False
    docker_socket: bool = False
    # port on the server -> port in the container, only where other machines can reach it
    public: dict[int, int] = field(default_factory=dict)

    @property
    def is_front(self) -> bool:
        """Other machines can talk to it, so its log shows real visitors.

        The logs of inner containers are left alone on purpose: they repeat the same visits, and an app
        that logs what visitors type would let them forge a line that gets someone else blocked.
        """
        return self.host_network or bool(self.public)


def _loopback(address: str) -> bool:
    return address.startswith("127.") or address == "::1"


def _inspect(short: dict) -> Container:
    info = call("GET", f"/containers/{short['Id']}/json")
    host = info.get("HostConfig") or {}
    public = {p["PublicPort"]: p["PrivatePort"] for p in short.get("Ports") or []
              if p.get("PublicPort") and not _loopback(p.get("IP") or "0.0.0.0")}
    return Container(
        id=info["Id"], name=info["Name"].lstrip("/"), image=info["Config"]["Image"], log_path=info.get("LogPath") or "",
        log_driver=(host.get("LogConfig") or {}).get("Type", ""), host_network=host.get("NetworkMode") == "host",
        privileged=bool(host.get("Privileged")), public=public, pid=(info.get("State") or {}).get("Pid") or 0,
        ports=sorted({int(p.split("/")[0]) for p in info["Config"].get("ExposedPorts") or {} if p.endswith("/tcp")}),
        docker_socket=any("docker.sock" in (m.get("Source") or "") for m in info.get("Mounts") or []))


class Docker:
    """A short-lived cache, because several watchers ask the same question."""
    KEEP = 15

    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self.lock = threading.Lock()
        self.read_at = 0.0
        self.cached: list[Container] = []

    def running(self) -> list[Container]:
        if not self.enabled or not os.path.exists(SOCKET):
            return []
        with self.lock:
            if time.monotonic() - self.read_at > self.KEEP or not self.read_at:
                found = []
                try:
                    for short in call("GET", "/containers/json"):
                        try:
                            found.append(_inspect(short))
                        except (DockerError, KeyError, TypeError):
                            continue  # it stopped between the two questions
                    self.cached = found
                except DockerError as exc:
                    log.warning("%s", exc)
                self.read_at = time.monotonic()
            return self.cached

    def by_port(self, port: int) -> Container | None:
        return next((c for c in self.running() if port in c.public), None)

    def by_pid(self, pid: int) -> Container | None:
        try:
            with open(f"/proc/{pid}/cgroup", encoding="utf-8", errors="replace") as f:
                match = _CGROUP.search(f.read())
        except OSError:
            return None
        return next((c for c in self.running() if match and c.id == match[1]), None)


def pause(container_id: str) -> None:
    """Freezes every program in the container. Nothing is lost, and unpause undoes it."""
    if not re.fullmatch(r"[0-9a-f]{64}", container_id):
        raise DockerError("not a container id")
    call("POST", f"/containers/{container_id}/pause")


def unpause(container_id: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", container_id):
        raise DockerError("not a container id")
    call("POST", f"/containers/{container_id}/unpause")
