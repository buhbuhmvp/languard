"""Enforcement: firewall blocks and port closure.

Two distinct capabilities, deliberately named apart because conflating them is how a tool ends
up lying to its user:

BLOCK  (enforced, survives reboot)
    A Windows Firewall rule that stops traffic between this machine and one device, on every
    port or on named ports. This is real enforcement: the packets are dropped by the OS packet
    filter. Needs Administrator. It protects THIS machine and blocks this machine's access; it
    does not stop that device talking to a third device on the LAN.

PAUSE  (soft, reversible, needs raw sockets)
    ARP redirect of that device's gateway traffic, in pause.py. Works when the firewall is not
    available, but is defeated by a reboot or a static ARP entry.

CLOSE PORT is a BLOCK scoped to one port. It cannot close a listening socket on another
machine - that socket belongs to that machine's OS, which is not ours to touch. What it does is
make that port unreachable from here, which is the useful and honest interpretation.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path

from .core import IS_WINDOWS, app_dir, utcnow

RULE_PREFIX = "LanGuard"


class BlockError(Exception):
    pass


class NotElevated(BlockError):
    pass


def is_elevated() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


@dataclass
class Block:
    target_ip: str
    ports: list[int] = field(default_factory=list)   # empty means every port
    direction: str = "both"                          # both | in | out
    created: str = field(default_factory=utcnow)
    reason: str = ""

    @property
    def rule_name(self) -> str:
        ports = "all" if not self.ports else "-".join(str(p) for p in sorted(self.ports))
        ip = self.target_ip.replace(".", "_")
        return f"{RULE_PREFIX}-{ip}-{ports}-{self.direction}"

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["rule_name"] = self.rule_name
        return d


class FirewallBlocker:
    """Creates and removes Windows Firewall rules. Every change is idempotent and audited."""

    def __init__(self, log=None) -> None:
        self._log = log or (lambda _m: None)
        self.state_path = app_dir() / "blocks.json"
        self.blocks: dict[str, Block] = {}
        self._load()

    # -- persistence -------------------------------------------------------

    def _load(self) -> None:
        if not self.state_path.exists():
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        for rec in data:
            try:
                b = Block(rec["target_ip"], list(rec.get("ports") or []),
                          rec.get("direction", "both"), rec.get("created", utcnow()),
                          rec.get("reason", ""))
                self.blocks[b.rule_name] = b
            except (KeyError, ValueError):
                continue

    def _save(self) -> None:
        try:
            self.state_path.write_text(
                json.dumps([b.to_dict() for b in self.blocks.values()], indent=1),
                encoding="utf-8")
        except OSError:
            pass

    # -- validation --------------------------------------------------------

    def validate(self, target_ip: str, ports: list[int]) -> None:
        """Refuse anything that would cut this machine off from its own network."""
        try:
            addr = ip_address(target_ip)
        except ValueError:
            raise BlockError(f"{target_ip!r} is not an IP address")
        if addr.is_loopback:
            raise BlockError("Refusing to block loopback: it is this machine's own stack.")
        if addr.is_multicast or addr.is_unspecified:
            raise BlockError(f"{target_ip} is not a host address.")
        if not addr.is_private:
            raise BlockError(
                f"{addr} is not a private address. LanGuard only blocks devices on the LAN "
                "it is attached to."
            )
        for p in ports:
            if not 1 <= int(p) <= 65535:
                raise BlockError(f"port {p} out of range")

    # -- rule management ---------------------------------------------------

    def _run_netsh(self, args: list[str]) -> tuple[int, str]:
        try:
            kw = {"capture_output": True, "text": True, "timeout": 30}
            if IS_WINDOWS:
                kw["creationflags"] = 0x08000000
            r = subprocess.run(["netsh", *args], **kw)
            return r.returncode, (r.stdout or "") + (r.stderr or "")
        except (OSError, subprocess.SubprocessError) as exc:
            return 1, str(exc)

    def _delete_rule(self, name: str) -> None:
        # Deleting a non-existent rule returns non-zero; that is fine and must not be an error.
        self._run_netsh(["advfirewall", "firewall", "delete", "rule", f"name={name}"])

    def _add_rule(self, b: Block) -> None:
        """Add both directions. Windows firewall rules are unidirectional."""
        dirs = ["in", "out"] if b.direction == "both" else [b.direction]
        for d in dirs:
            self._delete_rule(b.rule_name + ("-in" if d == "in" else "-out"))
            args = [
                "advfirewall", "firewall", "add", "rule",
                f"name={b.rule_name}-{d}",
                f"dir={d}",
                "action=block",
                f"remoteip={b.target_ip}",
            ]
            if b.ports:
                args.append("protocol=TCP")
                args.append("localport=" + ",".join(str(p) for p in b.ports))
            code, out = self._run_netsh(args)
            if code != 0:
                raise BlockError(f"netsh refused the rule: {out.strip()[:300]}")

    def block(self, target_ip: str, ports: list[int] | None = None,
              direction: str = "both", reason: str = "") -> Block:
        self.validate(target_ip, ports or [])
        if not is_elevated():
            raise NotElevated(
                "Firewall blocks need Administrator. Run LanGuard elevated, or use "
                "'pause' (ARP redirect) which needs Npcap but not the firewall."
            )
        b = Block(target_ip, sorted(set(ports or [])), direction, utcnow(), reason)
        self._add_rule(b)
        self.blocks[b.rule_name] = b
        self._save()
        self._log(f"blocked {target_ip} "
                  f"{'all ports' if not b.ports else 'ports ' + ','.join(map(str, b.ports))} "
                  f"({direction})")
        return b

    def unblock(self, target_ip: str) -> int:
        removed = 0
        for name, b in list(self.blocks.items()):
            if b.target_ip != target_ip:
                continue
            for d in ("in", "out"):
                self._delete_rule(f"{name}-{d}")
                self._delete_rule(name)
            del self.blocks[name]
            removed += 1
        if removed:
            self._save()
            self._log(f"unblocked {target_ip} ({removed} rule set(s) removed)")
        return removed

    def unblock_all(self) -> int:
        total = 0
        for ip in {b.target_ip for b in self.blocks.values()}:
            total += self.unblock(ip)
        return total

    def close_port(self, target_ip: str, port: int, reason: str = "") -> Block:
        """Block one port on one device. Cannot close their socket - makes it unreachable."""
        return self.block(target_ip, [port], "both", reason)

    def active(self) -> list[Block]:
        return sorted(self.blocks.values(), key=lambda b: (b.target_ip, b.ports))

    def verify(self, b: Block) -> bool:
        """Ask Windows whether the rule actually exists, rather than trusting our own state.

        The precedence here matters: `a and b or c` reads as `(a and b) or c`, so an earlier
        version returned True whenever netsh exited 0 regardless of what the rule contained.
        """
        code, out = self._run_netsh(
            ["advfirewall", "firewall", "show", "rule", f"name={b.rule_name}-in"])
        if code != 0:
            return False
        return b.target_ip in out
