"""Blocks addresses with nftables, in a table of its own so other firewall rules are untouched.

The hook is prerouting, not input: traffic to published Docker ports never reaches input.
Every block and the lockdown have a kernel timeout, so they end on time even if Guardian is not running.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import subprocess

log = logging.getLogger("guardian.firewall")
TABLE = "inet guardian"
# Only ports in dbports are counted: databases that are open to the internet. Nothing is stopped here.
COUNTING = f"""
table {TABLE} {{
  set dbports {{ type inet_service; }}
  set dbseen4 {{ type ipv4_addr; size 65535; flags dynamic, timeout; timeout 10m; }}
  set dbseen6 {{ type ipv6_addr; size 65535; flags dynamic, timeout; timeout 10m; }}
  set dbout4 {{ type ipv4_addr; size 65535; flags dynamic, timeout; timeout 1h; }}
  set dbout6 {{ type ipv6_addr; size 65535; flags dynamic, timeout; timeout 1h; }}
  chain visitors {{
    type filter hook prerouting priority -140; policy accept;
    iif lo accept
    ct state != new accept
    ip saddr @allow4 accept
    ip6 saddr @allow6 accept
    tcp dport @dbports update @dbseen4 {{ ip saddr counter }}
    tcp dport @dbports update @dbseen6 {{ ip6 saddr counter }}
  }}
  chain taken {{
    # after Docker has put the published port back, so the port is the one visitors use
    type filter hook postrouting priority 300; policy accept;
    ip daddr @allow4 accept
    ip6 daddr @allow6 accept
    ct direction reply tcp sport @dbports update @dbout4 {{ ip daddr counter }}
    ct direction reply tcp sport @dbports update @dbout6 {{ ip6 daddr counter }}
  }}
}}
"""


class FirewallError(RuntimeError):
    pass


class Firewall:
    counting = True

    def _nft(self, script: str) -> None:
        try:
            proc = subprocess.run(["nft", "-f", "-"], input=script, text=True, capture_output=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise FirewallError(f"cannot run nft: {exc}") from exc
        if proc.returncode:
            raise FirewallError(proc.stderr.strip()[:500] or "nft failed")

    def setup(self, never_block: list, blocks: list[tuple[str, int]], closed: list[int] = (),
              lockdown: int = 0) -> None:
        """(Re)create the table in one transaction, so there is no unprotected gap."""
        allow = {4: [], 6: []}
        for net in ipaddress.collapse_addresses(n for n in never_block if n.version == 4):
            allow[4].append(str(net))
        for net in ipaddress.collapse_addresses(n for n in never_block if n.version == 6):
            allow[6].append(str(net))
        block = {4: [], 6: []}
        for key, seconds in blocks:
            net = ipaddress.ip_network(key)
            block[net.version].append(f"{self._element(net)} timeout {max(1, int(seconds))}s")

        def elements(items: list[str]) -> str:
            return f"elements = {{ {', '.join(items)} }}" if items else ""

        self._nft(f"""
add table {TABLE}
delete table {TABLE}
table {TABLE} {{
  set allow4 {{ type ipv4_addr; flags interval; {elements(allow[4])} }}
  set allow6 {{ type ipv6_addr; flags interval; {elements(allow[6])} }}
  set block4 {{ type ipv4_addr; flags timeout; {elements(block[4])} }}
  set block6 {{ type ipv6_addr; flags interval, timeout; {elements(block[6])} }}
  set closed {{ type inet_service; {elements([str(int(p)) for p in closed])} }}
  set locked {{ type inet_proto; flags timeout; {elements([f"{p} timeout {int(lockdown)}s" for p in ("tcp", "udp")] if lockdown > 0 else [])} }}
  chain guard {{
    type filter hook prerouting priority raw; policy accept;
    iif lo accept
    ip saddr @allow4 accept
    ip6 saddr @allow6 accept
    ip saddr @block4 counter drop
    ip6 saddr @block6 counter drop
  }}
  chain doors {{
    # after connection tracking, before Docker redirects published ports. Only new connections from
    # outside are stopped; what the server and its containers open themselves keeps working.
    type filter hook prerouting priority mangle; policy accept;
    iif lo accept
    ct state != new accept
    ip saddr @allow4 accept
    ip6 saddr @allow6 accept
    meta l4proto @locked counter drop
    meta l4proto {{ tcp, udp }} th dport @closed counter drop
  }}
}}
""")
        # Counting is extra. If this version of nft refuses it, the blocking above must stay in place.
        try:
            self._nft(COUNTING)
            self.counting = True
        except FirewallError as exc:
            self.counting = False
            log.warning("connections to databases are not counted: %s", str(exc)[:200])

    @staticmethod
    def _element(net) -> str:
        return str(net.network_address) if net.version == 4 else str(net)

    def block(self, key: str, seconds: int) -> None:
        net = ipaddress.ip_network(key)
        item, name = self._element(net), f"block{net.version}"
        # add, delete, add: replaces the timeout when the address is already listed
        self._nft(f"add element {TABLE} {name} {{ {item} timeout {int(seconds)}s }}\n"
                  f"delete element {TABLE} {name} {{ {item} }}\n"
                  f"add element {TABLE} {name} {{ {item} timeout {int(seconds)}s }}\n")

    def unblock(self, key: str) -> None:
        net = ipaddress.ip_network(key)
        item, name = self._element(net), f"block{net.version}"
        self._nft(f"add element {TABLE} {name} {{ {item} timeout 1s }}\n"
                  f"delete element {TABLE} {name} {{ {item} }}\n")

    def close_port(self, port: int) -> None:
        self._nft(f"add element {TABLE} closed {{ {int(port)} }}\n")

    def open_port(self, port: int) -> None:
        self._nft(f"add element {TABLE} closed {{ {int(port)} }}\ndelete element {TABLE} closed {{ {int(port)} }}\n")

    def lockdown(self, seconds: int) -> None:
        self.unlock()
        self._nft(f"add element {TABLE} locked {{ tcp timeout {int(seconds)}s, udp timeout {int(seconds)}s }}\n")

    def unlock(self) -> None:
        self._nft(f"flush set {TABLE} locked\n")

    def watch_databases(self, ports: list[int]) -> None:
        if not self.counting:
            return
        self._nft(f"flush set {TABLE} dbports\n" + (f"add element {TABLE} dbports {{ {', '.join(str(int(p)) for p in ports)} }}\n" if ports else ""))

    def database_traffic(self) -> tuple[dict[str, int], dict[str, int]]:
        """(new connections in the last minutes, bytes sent) for each address outside."""
        def read(name: str, what: str) -> dict[str, int]:
            proc = subprocess.run(["nft", "-j", "list", "set", *TABLE.split(), name], capture_output=True, text=True, timeout=15)
            found = {}
            if proc.returncode == 0:
                for part in json.loads(proc.stdout or "{}").get("nftables", []):
                    for item in (part.get("set") or {}).get("elem", []):
                        item = item.get("elem", {}) if isinstance(item, dict) else {}
                        if "val" in item:
                            found[str(item["val"])] = (item.get("counter") or {}).get(what, 0)
            return found
        return ({**read("dbseen4", "packets"), **read("dbseen6", "packets")}, {**read("dbout4", "bytes"), **read("dbout6", "bytes")})

    def ready(self) -> bool:
        proc = subprocess.run(["nft", "list", "chain", "inet", "guardian", "doors"], capture_output=True, timeout=15)
        return proc.returncode == 0

    def remove(self) -> None:
        self._nft(f"add table {TABLE}\ndelete table {TABLE}\n")


class NullFirewall(Firewall):
    """For tests and `replay`: records calls, touches nothing."""

    def __init__(self):
        self.blocked: dict[str, int] = {}
        self.closed: set[int] = set()
        self.locked = 0
        self.databases: list[int] = []
        self.traffic: tuple[dict, dict] = ({}, {})

    def watch_databases(self, ports):
        self.databases = list(ports)

    def database_traffic(self):
        return self.traffic

    def setup(self, never_block, blocks, closed=(), lockdown=0):
        self.blocked, self.closed, self.locked = {k: s for k, s in blocks}, set(closed), lockdown

    def close_port(self, port):
        self.closed.add(port)

    def open_port(self, port):
        self.closed.discard(port)

    def lockdown(self, seconds):
        self.locked = seconds

    def unlock(self):
        self.locked = 0

    def block(self, key, seconds):
        self.blocked[key] = seconds

    def unblock(self, key):
        self.blocked.pop(key, None)

    def ready(self):
        return True

    def remove(self):
        self.blocked.clear()
