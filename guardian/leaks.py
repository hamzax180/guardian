"""Finds secrets that visitors can download, by asking your own website for them as a visitor would.

Also looks at the live pages for a script from a new place, which is how card stealers usually arrive.
"""
from __future__ import annotations

import http.client
import logging
import os
import re
import secrets
import socket
import ssl
import threading
import time
from urllib.parse import quote, urljoin, urlsplit

from . import content
from .config import Config
from .containers import Docker
from .events import Event, count, redact
from .netwatch import DATABASE_PORTS

log = logging.getLogger("guardian.leaks")
ALWAYS_ASK = ("/.env", "/.env.local", "/.env.production", "/.git/HEAD", "/.git/config", "/.aws/credentials", "/.htpasswd", "/id_rsa",
              "/backup.sql", "/dump.sql", "/database.sql", "/db.sql", "/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.old")
RISKY_NAME = re.compile(r"(?i)^\.env(?:[.\w-]*)$|^\.htpasswd$|^id_(?:rsa|ed25519|ecdsa)$|\.(?:sql|dump|pem|key|sqlite3?|bak|old|orig|swp)$|"
                        r"\.(?:sql|tar)\.gz$|(?:backup|dump)[\w.-]*\.(?:zip|tgz|gz|rar|7z)$|~$")
SKIP_DIRS = {"node_modules", "vendor", ".cache", "cache", "__pycache__"}
FIX = "Move the file out of the website folder, change every password and key in it, and block names that start with a dot."


def new_only(store, name: str, found: dict) -> dict:
    """Problems that were not there last time. Remembers the current ones, so each is reported once."""
    known = store.get(name, [])
    store.set(name, sorted(found))
    return {k: v for k, v in found.items() if k not in known}


class _Local(http.client.HTTPSConnection):
    """HTTPS to this server itself: the name is the website's, the address is always this machine."""

    def __init__(self, address: str, port: int, name: str, timeout: float):
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # it never leaves this machine
        super().__init__(address, port, timeout=timeout, context=context)
        self.name = name

    def connect(self) -> None:
        self.sock = self._context.wrap_socket(socket.create_connection((self.host, self.port), self.timeout), server_hostname=self.name)


class Website:
    def __init__(self, scheme: str, name: str, port: int, agent: str, local: bool = True):
        self.scheme, self.name, self.port, self.agent, self.local = scheme, name, port, agent, local

    @property
    def label(self) -> str:
        return f"{self.scheme}://{self.name}" + ("" if self.port in (80, 443) else f":{self.port}")

    def get(self, path: str, limit: int = 200_000) -> tuple[int, bytes, str]:
        """(status, start of the body, where it redirects to). Never follows a redirect by itself."""
        address = "127.0.0.1" if self.local else self.name
        if self.scheme == "https":
            connection = _Local(address, self.port, self.name, 8) if self.local else http.client.HTTPSConnection(address, self.port, timeout=8)
        else:
            connection = http.client.HTTPConnection(address, self.port, timeout=8)
        try:
            host = self.name if self.port in (80, 443) else f"{self.name}:{self.port}"
            connection.request("GET", quote(path, safe="/%?=&~.-_"), headers={"Host": host, "User-Agent": self.agent, "Accept": "*/*"})
            answer = connection.getresponse()
            return answer.status, answer.read(limit), answer.getheader("Location") or ""
        except (OSError, http.client.HTTPException, ValueError):
            return 0, b"", ""
        finally:
            connection.close()


class Leaks:
    def __init__(self, cfg: Config, store, emit, docker: Docker, access):
        self.cfg, self.store, self.emit, self.docker, self.access = cfg, store, emit, docker, access
        # a name nobody can guess, so only our own visits are left out of the statistics
        access.self_check = self.agent = f"Guardian-self-check/{secrets.token_hex(12)}"

    def websites(self) -> list[Website]:
        found = {}
        for address in self.cfg.websites:
            part = urlsplit(address)
            if part.scheme in ("http", "https") and part.hostname:
                port = part.port or (443 if part.scheme == "https" else 80)
                found[(part.hostname, port)] = Website(part.scheme, part.hostname, port, self.agent, local=self._answers(port))
        names = sorted({urlsplit(a).hostname for a in self.cfg.websites if urlsplit(a).hostname}) or ["localhost"]
        ports = {80, 443} | {p for c in self.docker.running() for p, inner in c.public.items() if inner not in DATABASE_PORTS}
        for port in sorted(ports)[:12]:
            if self._answers(port):
                found.setdefault((names[0], port), Website("https" if port in (443, 8443) else "http", names[0], port, self.agent))
        return list(found.values())

    @staticmethod
    def _answers(port: int) -> bool:
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return True
        except OSError:
            return False

    # --- files that should not be downloadable ---
    def _risky_files(self) -> dict[str, str]:
        """URL path -> file, for files on this disk whose names suggest secrets. Every parent folder may be the website's root."""
        found = {}
        for root in self.cfg.web_roots:
            for folder, dirs, files in os.walk(root):
                if ".git" in dirs:
                    files = [*files, ".git/HEAD"]
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS and d != ".git"]
                for name in files:
                    if RISKY_NAME.search(name) or name == ".git/HEAD":
                        path = os.path.join(folder, name)
                        parts = path[len(root):].strip("/").split("/")
                        for start in range(min(len(parts), 4)):
                            found.setdefault("/" + "/".join(parts[start:]), path)
                if len(found) > 400:
                    return found
        return found

    def ask(self, sites: list[Website], paths: dict[str, str | None]) -> dict[str, dict]:
        found = {}
        for site in sites:
            for path, file in paths.items():
                status, body, _ = site.get(path)
                if status not in (200, 206) or not body:
                    continue
                what = content.secret_file(body)
                if not what and file:  # proof without knowing the format: the website sent exactly this file
                    try:
                        with open(os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
                            start = f.read(512)
                    except OSError:
                        start = b""
                    what = "a private file" if len(start) >= 32 and body.startswith(start) else None
                if what:
                    found[f"{site.label}{path}"] = {"address": f"{site.label}{path}", "contains": what, **({"file": file} if file else {})}
        return found

    def scan(self, *_) -> str:
        sites = self.websites()
        found = self.ask(sites, {**{p: None for p in ALWAYS_ASK}, **self._risky_files()})
        for key, detail in new_only(self.store, "leaks", found).items():
            self.emit(Event("leaks", "leak", f"Anyone can download {detail['contains']}", "critical", subject=key, detail={**detail, "advice": FIX}))
        keys = self._keys_in_pages(sites)
        for key, detail in new_only(self.store, "leaked_keys", keys).items():
            self.emit(Event("leaks", "leak", f"A secret key is visible in your website: {', '.join(detail['kinds'])}", "critical", subject=key,
                            detail={**detail, "advice": "Make a new key, delete the old one, and keep the new one on the server only."}))
        if not sites:
            return "no website found on this server"
        n = len(found) + len(keys)
        return count(n, "secret") + " can be downloaded" if n else "nothing found on " + count(len(sites), "website")

    def _keys_in_pages(self, sites: list[Website]) -> dict[str, dict]:
        """Secret keys that a developer left in the code every visitor receives."""
        found = {}
        for site in sites:
            _, page, _ = self._page(site)
            scripts = {urljoin(site.label + "/", s.decode("utf-8", "replace")) for s in
                       re.findall(rb"<script\b[^>]{0,300}?\bsrc\s*=\s*['\"]?([^'\"\s>]{1,500})", page, re.I)}
            bodies = {site.label + "/": page}
            for address in sorted(scripts)[:25]:
                part = urlsplit(address)
                if part.hostname == site.name:
                    bodies[address.split("?")[0]] = site.get(part.path + (f"?{part.query}" if part.query else ""), 3_000_000)[1]
            for address, body in bodies.items():
                kinds = content.secrets_in(body)
                if kinds:
                    found[address] = {"address": address, "kinds": kinds}
        return found

    def _page(self, site: Website, path: str = "/") -> tuple[int, bytes, str]:
        for _ in range(4):
            status, body, to = site.get(path, 1_000_000)
            part = urlsplit(urljoin(f"{site.label}{path}", to)) if to else None
            if status not in (301, 302, 303, 307, 308) or not part or part.hostname != site.name or part.scheme != site.scheme:
                return status, body, path
            path = (part.path or "/") + (f"?{part.query}" if part.query else "")
        return 0, b"", path

    def check_downloads(self) -> None:
        """Somebody fetched something that looks like a secret. Fetch it too, to see if they really got it."""
        hits = {}
        while self.access.secret_hits:
            path, ip, _ = self.access.secret_hits.popleft()
            hits.setdefault(path, set()).add(ip)
        if not hits:
            return
        files = self._risky_files()
        for key, detail in self.ask(self.websites(), {p: files.get(p) for p in list(hits)[:20]}).items():
            who = sorted(hits[next(p for p in hits if key.endswith(p))])
            self.emit(Event("leaks", "leak", f"Someone downloaded {detail['contains']} from your website", "critical", subject=f"download:{key}",
                            detail={**detail, "downloaded_by": who[:8], "advice": FIX}))

    # --- the pages visitors get ---
    def check_pages(self) -> None:
        known: dict = self.store.get("page_scripts", {})
        for site in self.websites():
            status, page, _ = self._page(site)
            if status != 200 or not page:
                continue
            found = content.suspicious("page.html", page)
            if found and self._new_problem(site.label, found[0]):
                self.emit(Event("leaks", found[0], f"{'Your website was defaced' if found[0] == 'defaced' else 'Your website sends visitors harmful code'}: {site.label}",
                                "critical", subject=f"page:{site.label}", detail={"address": site.label, "matched": redact(found[3].decode("utf-8", "replace"), 200)}))
            elif not found:
                self.store.set("page_problems", [p for p in self.store.get("page_problems", []) if not p.startswith(site.label + " ")])
            hosts = content.script_hosts(page) - {site.name}
            new = hosts - set(known.get(site.label, hosts))
            known[site.label] = sorted(set(known.get(site.label, [])) | hosts)
            if new:
                self.emit(Event("leaks", "new-script", f"Your website now loads a script from {', '.join(sorted(new))}"[:200], "high", subject=f"script:{site.label}",
                                detail={"address": site.label, "new_script_from": sorted(new)[:10],
                                        "note": "Expected if you just added a tool such as a chat or statistics. Card stealers look the same."}))
        self.store.set("page_scripts", known)

    def _new_problem(self, label: str, kind: str) -> bool:
        problems = self.store.get("page_problems", [])
        if f"{label} {kind}" in problems:
            return False
        self.store.set("page_problems", [*problems, f"{label} {kind}"][-100:])
        return True

    def run(self, stop: threading.Event) -> None:
        next_look = time.monotonic() + 60
        while not stop.is_set():
            self.check_downloads()
            if time.monotonic() > next_look:
                next_look = time.monotonic() + 3600
                self.check_pages()
                self.scan()
            stop.wait(5)
