"""Pause Internet: block one device's traffic to the gateway, reversibly.

WHAT THIS DOES
    Answers the target's ARP request for the gateway with this machine's MAC, then drops the
    packets it receives instead of forwarding them. To the target, the internet stops working.
    Deleting the hijacked ARP entry restores normal service.

WHAT THIS DOES NOT DO
    It does not remove the device from the LAN. It can still reach other LAN devices - a
    printer, a NAS, another guest. It does not survive the target rebooting, or a static ARP
    entry on the target, or the target using its own DNS/VPN. It only affects traffic that
    would have gone through this machine's gateway.

Those limits are repeated in the GUI confirmation because a tool that overstates its reach is
worse than no tool.

Requires elevation: forging ARP replies needs a raw socket. Without elevation this raises
PrivilegeError rather than silently doing nothing.
"""

from __future__ import annotations

import atexit
import json
import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Callable

from .core import IS_WINDOWS, Interface, app_dir, utcnow

DEFAULT_MINUTES = 30
MAX_MINUTES = 24 * 60


class PauseError(Exception):
    pass


class PrivilegeError(PauseError):
    pass


class RefusedTarget(PauseError):
    """The requested target is one this tool must never block."""


def have_raw_socket() -> bool:
    """True if we can create the socket ARP forging needs.

    Windows needs Administrator and usually Npcap/WinPcap for packet injection; without it the
    honest answer is 'cannot', not 'will try and maybe drop packets'.
    """
    if IS_WINDOWS:
        try:
            import ctypes
            elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            elevated = False
        if not elevated:
            return False
        try:
            import scapy.all  # noqa: F401
            return True
        except Exception:
            return False
    return os.geteuid() == 0


@dataclass
class Pause:
    target_ip: str
    target_mac: str
    gateway_ip: str
    gateway_mac: str
    started: str
    expires: str
    seconds: int
    active: bool = True
    reason: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


class PauseManager:
    """Applies, tracks, expires and always undoes pauses.

    Every pause is registered with atexit and with SIGINT/SIGTERM handlers, so an interrupted
    run restores the network. A pause that outlives its process would leave a device unable to
    reach the internet with no visible cause, which is worse than never pausing at all.
    """

    def __init__(self, lan: Interface, log: Callable[[str], None] | None = None,
                 dry_run: bool = False) -> None:
        self.lan = lan
        self._log = log or (lambda _m: None)
        self.dry_run = dry_run
        self.active: dict[str, Pause] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.log_path = app_dir() / "audit.jsonl"
        self._installed_hooks = False

    # -- validation --------------------------------------------------------

    def validate(self, target_ip: str) -> None:
        """Refuse targets that would break the operator's own network or are not on this LAN."""
        try:
            addr = ip_address(target_ip)
        except ValueError:
            raise RefusedTarget(f"{target_ip!r} is not an IP address")

        if addr.is_loopback:
            raise RefusedTarget("Refusing to pause loopback: it is this machine's own stack.")
        if addr.is_multicast or addr.is_unspecified:
            raise RefusedTarget(f"{target_ip} is not a host address.")
        if str(addr) == self.lan.address:
            raise RefusedTarget(
                "Refusing to pause this machine: you would lose your own internet access "
                "with no way to reach the UI to undo it."
            )
        if self.lan.gateway and str(addr) == self.lan.gateway:
            raise RefusedTarget(
                f"Refusing to pause the gateway ({addr}): every device on the LAN would lose "
                "internet access, including this one."
            )
        if addr not in self.lan.network:
            raise RefusedTarget(
                f"{addr} is not on this LAN ({self.lan.network}). LanGuard only acts on the "
                "network it is attached to."
            )
        # a DHCP server is often not the gateway; blocking it strands every client
        if str(addr).endswith(".1") and str(addr) != self.lan.address:
            self._log(f"note: {addr} looks like infrastructure (.1); pausing it may affect "
                      "other devices")

    # -- audit -------------------------------------------------------------

    def audit(self, action: str, data: dict) -> None:
        rec = {"at": utcnow(), "action": action, **data}
        try:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        except OSError:
            pass
        self._log(f"audit: {action} {data.get('target_ip', '')}")

    # -- arp helpers -------------------------------------------------------

    def _gateway_mac(self) -> str:
        from .core import read_arp_table
        if not self.lan.gateway:
            raise PauseError("No gateway known for this interface; cannot redirect traffic.")
        for e in read_arp_table():
            if e.ip == self.lan.gateway:
                return e.mac
        raise PauseError(
            f"Gateway {self.lan.gateway} is not in the ARP table. Send it some traffic first."
        )

    def _target_mac(self, ip: str) -> str:
        from .core import read_arp_table
        for e in read_arp_table():
            if e.ip == ip:
                return e.mac
        raise RefusedTarget(
            f"No MAC known for {ip}. The device must be online and in the ARP table before it "
            "can be paused - a device that is not there cannot have its gateway spoofed."
        )

    # -- lifecycle ---------------------------------------------------------

    def _install_hooks(self) -> None:
        if self._installed_hooks:
            return
        self._installed_hooks = True
        atexit.register(self.stop_all)

        def handler(signum, _frame):
            self._log(f"signal {signum}: restoring ARP entries before exit")
            self.stop_all()
            raise SystemExit(0)

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass  # not on the main thread, or unsupported: atexit still covers us

    def pause(self, target_ip: str, minutes: int = DEFAULT_MINUTES, reason: str = "") -> Pause:
        self.validate(target_ip)
        if not 1 <= minutes <= MAX_MINUTES:
            raise PauseError(f"duration must be 1-{MAX_MINUTES} minutes")

        target_mac = self._target_mac(target_ip)
        gateway_ip = self.lan.gateway or ""
        gateway_mac = self._gateway_mac()

        if self.dry_run:
            self._log(f"[dry-run] would tell {target_ip} that {gateway_ip} is at "
                      f"{self.lan.mac or 'this machine'}, then drop its outbound packets")
            p = Pause(target_ip, target_mac, gateway_ip, gateway_mac,
                      utcnow(), utcnow(), minutes * 60, active=False, reason=reason)
            return p

        if not have_raw_socket():
            raise PrivilegeError(
                "Pausing needs to forge ARP replies, which requires Administrator and Npcap. "
                "Run LanGuard as Administrator, or use --dry-run to see what it would do."
            )

        import threading as _t
        stop = _t.Event()

        def poison_loop() -> None:
            try:
                from scapy.all import ARP, Ether, sendp
            except Exception as exc:  # pragma: no cover - depends on Npcap
                self._log(f"scapy unavailable: {exc}")
                return
            pkt = (
                Ether(dst=target_mac) /
                ARP(op=2, psrc=gateway_ip, hwsrc=self.lan.mac or "00:00:00:00:00:00",
                    pdst=target_ip, hwdst=target_mac)
            )
            while not stop.is_set():
                try:
                    sendp(pkt, verbose=False, iface_hint=None)
                except Exception as exc:
                    self._log(f"arp send failed: {exc}")
                    return
                stop.wait(2.0)

        thread = _t.Thread(target=poison_loop, daemon=True)
        thread.start()

        p = Pause(target_ip, target_mac, gateway_ip, gateway_mac,
                  utcnow(),
                  (datetime.now(timezone.utc) + timedelta(minutes=minutes))
                  .replace(microsecond=0).isoformat(),
                  minutes * 60, active=True, reason=reason)
        with self._lock:
            self.active[target_ip] = p
        self._stop_map[target_ip] = stop
        self._install_hooks()
        self.audit("pause", {"target_ip": target_ip, "mac": target_mac,
                             "minutes": minutes, "reason": reason})
        return p

    _stop_map: dict[str, threading.Event] = {}

    def resume(self, target_ip: str) -> bool:
        with self._lock:
            p = self.active.pop(target_ip, None)
        stop = self._stop_map.pop(target_ip, None)
        if stop:
            stop.set()
        if not p:
            return False
        if not self.dry_run:
            self._restore(p)
        self.audit("resume", {"target_ip": target_ip, "mac": p.target_mac})
        return True

    def _restore(self, p: Pause) -> None:
        """Send the truthful ARP mapping back so the target relearns the real gateway."""
        try:
            from scapy.all import ARP, Ether, sendp
            real = (
                Ether(dst=p.target_mac) /
                ARP(op=2, psrc=p.gateway_ip, hwsrc=p.gateway_mac,
                    pdst=p.target_ip, hwdst=p.target_mac)
            )
            for _ in range(3):
                sendp(real, verbose=False)
        except Exception as exc:
            self._log(f"could not send corrective ARP to {p.target_ip}: {exc}. "
                      "Its cache will correct itself when the entry times out.")

    def stop_all(self) -> None:
        for ip in list(self.active):
            self.resume(ip)

    def sweep_expired(self) -> list[str]:
        """Expire anything past its lifetime. Returns the IPs that were restored."""
        now = datetime.now(timezone.utc)
        expired = []
        for ip, p in list(self.active.items()):
            try:
                exp = datetime.fromisoformat(p.expires)
            except ValueError:
                continue
            if now >= exp:
                self.resume(ip)
                self.audit("expire", {"target_ip": ip})
                expired.append(ip)
        return expired
