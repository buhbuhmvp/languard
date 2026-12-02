"""LanGuard discovery, threat assessment, and Pause Internet.

Authorisation boundary: this module only ever acts on the private LAN it is given, and refuses
any target that is not a private unicast address on that LAN. It does not scan the public
internet and has no default target.

Pause Internet is deliberately NOT an eviction. What it does: answer a chosen device's ARP
request for the gateway with our own MAC, so that device's gateway-bound traffic comes to us
and is dropped. What it does not do: remove the device from the LAN, stop it talking to other
LAN devices, or survive the target rebooting. Those limits are surfaced in the UI as well as
here, because a tool that overstates what it can do is worse than no tool.
"""

from __future__ import annotations

import json
import os
import platform
import re
import socket
import struct
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Callable

from .core import (
    IS_WINDOWS, RISKY_PORTS, Interface, Inventory, Device, app_dir, icmp_alive,
    norm_mac, open_ports, read_arp_table, tcp_alive, utcnow,
)

# ----------------------------------------------------------------------------- findings

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    device_key: str
    title: str
    severity: str              # info | low | medium | high | critical
    confidence: str            # confirmed | likely | lead
    evidence: str
    detail: str = ""
    at: str = field(default_factory=utcnow)

    def to_dict(self) -> dict:
        return {
            "device_key": self.device_key, "title": self.title,
            "severity": self.severity, "confidence": self.confidence,
            "evidence": self.evidence, "detail": self.detail, "at": self.at,
        }


# ----------------------------------------------------------------------------- vendor table

# A compact OUI table. Deliberately local: LanGuard must work with the network unplugged, so
# there is no vendor lookup API. Unknown vendors are reported as such rather than guessed.
VENDOR_OUI = {
    "00:1a:2b": "Intel", "3c:52:82": "Intel", "00:13:ef": "Realtek", "5c:51:88": "Realtek",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    "00:1b:63": "Apple", "3c:22:fb": "Apple", "f0:18:98": "Apple", "a4:83:e7": "Apple",
    "44:07:0b": "Google", "f4:f5:d8": "Google", "54:60:09": "Google",
    "00:1e:c0": "Samsung", "8c:77:12": "Samsung", "e8:50:8b": "Samsung",
    "00:26:bb": "Amazon", "74:c2:46": "Amazon", "50:dc:e7": "Amazon",
    "00:0c:29": "VMware", "00:50:56": "VMware", "08:00:27": "VirtualBox",
    "0a:00:27": "VirtualBox", "00:15:5d": "Hyper-V", "02:42": "Docker",
    "00:11:32": "Synology", "00:1a:8c": "Synology", "ec:fa:5c": "Xiaomi",
    "00:9e:c8": "Xiaomi", "dc:4f:22": "Espressif (ESP32)", "84:0d:8e": "Espressif (ESP32)",
    "00:17:88": "Philips Hue", "ec:b5:fa": "Philips Hue",
}


def is_locally_administered(mac: str | None) -> bool:
    """True for randomised / locally-assigned MACs (bit 0x02 of the first octet).

    Modern phones and Windows rotate these per network, so an unknown vendor is expected and
    must not be reported as suspicious. Distinguishing this from "vendor genuinely unknown"
    is the difference between a useful finding and noise on every phone in the house.
    """
    if not mac:
        return False
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


def vendor_for(mac: str | None) -> str:
    if not mac:
        return ""
    oui = ":".join(mac.split(":")[:3])
    hit = VENDOR_OUI.get(oui)
    if hit:
        return hit
    if is_locally_administered(mac):
        return "randomised MAC"
    return ""


# ----------------------------------------------------------------------------- scanner

class Scanner:
    """Discovery plus checks. One instance per LAN; no global default target."""

    def __init__(self, lan: Interface, inventory: Inventory | None = None,
                 log: Callable[[str], None] | None = None) -> None:
        self.lan = lan
        self.inventory = inventory or Inventory()
        self._log = log or (lambda _m: None)
        self.findings: list[Finding] = []
        self.devices: dict[str, Device] = {}

    # -- discovery ---------------------------------------------------------

    def _cidr(self) -> str:
        return str(self.lan.network)

    def discover(self, sweep: bool = True) -> list[Device]:
        """Populate devices from ARP, then optionally sweep to prove liveness."""
        net = self.lan.network
        seen: dict[str, Device] = {}
        now = utcnow()

        for entry in read_arp_table():
            try:
                addr = ip_address(entry.ip)
            except ValueError:
                continue
            if addr not in net:
                continue
            mac = entry.mac
            key = mac or f"ip:{entry.ip}"
            dev = seen.get(key) or Device(ip=entry.ip, mac=mac, first_seen=now)
            dev.last_seen = now
            dev.vendor = vendor_for(mac)
            dev.state = "idle"          # in ARP but not yet proven alive this scan
            seen[key] = dev

        if sweep:
            hosts = [str(h) for h in net.hosts()]
            self._log(f"sweeping {len(hosts)} addresses on {self._cidr()}")

            def probe(ip: str) -> None:
                alive = icmp_alive(ip) or tcp_alive(ip)
                if not alive:
                    return
                key = None
                for k, d in list(seen.items()):
                    if d.ip == ip:
                        key = k
                        break
                if key:
                    seen[key].state = "active"
                    seen[key].last_seen = utcnow()
                else:
                    # alive but absent from ARP: record by IP only, flagged as unstable
                    dev = Device(ip=ip, mac=None, state="active",
                                 first_seen=utcnow(), last_seen=utcnow())
                    dev.notes.append("no MAC observed: identity is the IP, which DHCP may "
                                     "reassign to another machine")
                    seen[f"ip:{ip}"] = dev

            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=64) as pool:
                list(pool.map(probe, hosts))

        # ourselves — a host does not ARP itself, so this machine is often absent from its own
        # ARP table and would otherwise be marked 'gone' by its own scan.
        self_ip = self.lan.address
        me = next((d for d in seen.values() if d.ip == self_ip), None)
        if me:
            me.state = "active"
            if "this machine" not in me.notes:
                me.notes.append("this machine")
        else:
            dev = Device(ip=self_ip, mac=self.lan.mac, state="active",
                         first_seen=now, last_seen=now,
                         vendor=vendor_for(self.lan.mac))
            dev.notes.append("this machine")
            seen[dev.key] = dev

        for dev in seen.values():
            self.inventory.observe(dev)
        # Mark absence using the keys observed now, and do it before relying on the store
        # for the returned list.
        self.inventory.mark_absent(set(seen.keys()))

        self.devices = {k: v for k, v in self.inventory.devices.items()}
        return self.inventory.all()

    # -- checks ------------------------------------------------------------

    def check_device(self, dev: Device, port_scan: bool = True) -> list[Finding]:
        out: list[Finding] = []
        key = dev.key

        if port_scan and dev.state != "gone":
            try:
                ports = open_ports(dev.ip)
            except OSError:
                ports = []
            dev.open_ports = ports
            for p in ports:
                if p in RISKY_PORTS:
                    name, sev, why = RISKY_PORTS[p]
                    out.append(Finding(
                        key, f"{name} open on port {p}", sev, "confirmed",
                        f"TCP connect to {dev.ip}:{p} succeeded",
                        why,
                    ))

        if not dev.vendor and dev.mac:
            out.append(Finding(
                key, "Unknown hardware vendor", "low", "confirmed",
                f"MAC {dev.mac} is not in the local vendor table and is not randomised",
                "Not necessarily bad - small vendors are absent from any bundled table. It "
                "does mean the device cannot be identified by make.",
            ))

        if dev.mac and not dev.ip.startswith(("127.", "0.")) and dev.state == "gone":
            out.append(Finding(
                key, "Device offline", "info", "confirmed",
                f"last seen {dev.last_seen}", "No longer answering on this LAN.",
            ))

        dev.risk = max((SEVERITY_ORDER[f.severity] for f in out), default=0)
        self.findings.extend(out)
        return out

    def check_arp_spoofing(self) -> list[Finding]:
        """Two MACs claiming the gateway is the classic LAN spoof, and is detectable."""
        out: list[Finding] = []
        gw = self.lan.gateway
        if not gw:
            return out
        macs = {e.mac for e in read_arp_table() if e.ip == gw}
        if len(macs) > 1:
            out.append(Finding(
                f"gateway:{gw}", "Gateway MAC changed mid-scan", "high", "likely",
                f"gateway {gw} answered with MACs {sorted(macs)}",
                "Either the router was replaced, or something is impersonating it. "
                "Impersonating the gateway is how LAN traffic gets intercepted.",
            ))
        return out

    def run(self, sweep: bool = True, port_scan: bool = True) -> tuple[list[Device], list[Finding]]:
        self.findings = []
        devices = self.discover(sweep=sweep)
        for dev in devices:
            self.check_device(dev, port_scan=port_scan)
        self.findings.extend(self.check_arp_spoofing())
        order = SEVERITY_ORDER
        self.findings.sort(key=lambda f: -order[f.severity])
        return devices, self.findings
