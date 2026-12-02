"""LanGuard core: LAN interface selection, device discovery, and the persisted inventory.

Design rules that the rest of the code depends on (see PORT-SPEC.md):

* A device is never invented. Every record traces back to an ARP entry, a neighbour-cache
  entry, or an answer to a probe.
* Virtual adapters are excluded by default. On a machine with Hyper-V, WSL, VirtualBox,
  Tailscale and a VPN installed, picking "the first interface" scans the wrong network.
* Discovery works without elevation. Only packet-forging (pause) needs it.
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
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
from pathlib import Path

APP = "LanGuard"
VERSION = "1.0.0"

IS_WINDOWS = platform.system() == "Windows"

# Adapter name fragments that mean "not the physical LAN". Tailscale, Hyper-V, WSL,
# VirtualBox host-only and VPN tunnels each present as an ordinary interface with a private
# address, so an address-based test alone selects the wrong one.
VIRTUAL_MARKERS = (
    "hyper-v", "vethernet", "virtualbox", "host-only", "wsl", "tailscale", "openvpn",
    "vpn", "loopback", "docker", "vmware", "virtual", "teredo", "isatap", "bluetooth",
    "wi-fi direct", "local area connection*",
)

# MAC prefixes belonging to hypervisor/container networking. The Windows adapter *name* is
# unreliable: VirtualBox's host-only adapter enumerates as plain "Ethernet adapter Ethernet 2",
# with nothing in the name to mark it virtual, but its MAC always starts 08:00:27.
VIRTUAL_OUI = {
    "08:00:27": "VirtualBox host-only",
    "0a:00:27": "VirtualBox host-only",
    "00:15:5d": "Hyper-V",
    "00:50:56": "VMware",
    "00:0c:29": "VMware",
    "02:42": "Docker",
    "00:16:3e": "Xen",
}

# Ports worth probing. Kept small: a home LAN sweep must stay under a minute.
PROBE_PORTS = (80, 443, 22, 445, 3389, 8080)

# Ports whose mere existence is a finding (PORT-SPEC §4a).
RISKY_PORTS = {
    23: ("Telnet", "medium", "cleartext remote login; credentials cross the LAN readable"),
    21: ("FTP", "medium", "cleartext file transfer; credentials cross the LAN readable"),
    445: ("SMB", "medium", "file sharing; the usual ransomware entry point on a home LAN"),
    3389: ("RDP", "high", "remote desktop exposed to the LAN; a brute-force target"),
    1900: ("UPnP", "medium", "devices can punch holes through the router without asking"),
    5555: ("ADB", "high", "Android debug bridge; often unauthenticated remote shell"),
    6379: ("Redis", "high", "often unauthenticated; arbitrary file write"),
    27017: ("MongoDB", "high", "historically unauthenticated by default"),
    5900: ("VNC", "high", "remote screen access, frequently with no password on home kit"),
}


# ----------------------------------------------------------------------------- utilities

def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def app_dir() -> Path:
    if IS_WINDOWS:
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    d = Path(base) / "LanGuard"
    d.mkdir(parents=True, exist_ok=True)
    return d


def norm_mac(raw: str) -> str | None:
    """Normalise a MAC to aa:bb:cc:dd:ee:ff, or None if it is not a real unicast MAC."""
    if not raw:
        return None
    hexs = re.sub(r"[^0-9a-fA-F]", "", raw).lower()
    if len(hexs) != 12:
        return None
    mac = ":".join(hexs[i:i + 2] for i in range(0, 12, 2))
    # all-zero and broadcast are placeholders, not identities
    if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None
    # multicast bit set -> not a host
    if int(mac[:2], 16) & 1:
        return None
    return mac


def is_private_net(net: IPv4Network) -> bool:
    return net.is_private and not net.is_loopback and not net.is_link_local


# ----------------------------------------------------------------------------- interfaces

@dataclass
class Interface:
    name: str
    address: str
    prefix: int
    gateway: str | None
    is_virtual: bool
    description: str = ""
    mac: str | None = None

    @property
    def network(self) -> IPv4Network:
        return ip_network(f"{self.address}/{self.prefix}", strict=False)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["network"] = str(self.network)
        return d


def _iface_macs() -> dict[str, str]:
    """Map adapter *name* -> MAC.

    `getmac` reports device paths (`\\Device\\Tcpip_{guid}`), not friendly names, so it cannot
    be joined to `ipconfig` output directly. The registry maps each GUID to the adapter name,
    which gives the missing link without needing elevation.
    """
    guids: dict[str, str] = {}
    out = _run([
        "reg", "query",
        r"HKLM\SYSTEM\CurrentControlSet\Control\Network"
        r"\{4d36e972-e325-11ce-bfc1-08002be10318}",
        "/s",
    ], timeout=20.0)
    current_guid = ""
    for line in out.splitlines():
        m = re.search(r"\{([0-9A-Fa-f-]{36})\}\\Connection", line)
        if m:
            current_guid = m.group(1).lower()
            continue
        m = re.search(r"^\s+Name\s+REG_SZ\s+(.+)$", line)
        if m and current_guid:
            guids[current_guid] = m.group(1).strip()
            current_guid = ""

    name_to_mac: dict[str, str] = {}
    for line in _run(["getmac", "/fo", "csv", "/nh"]).splitlines():
        parts = [p.strip('" ') for p in line.split('","')]
        if len(parts) < 2:
            continue
        mac = norm_mac(parts[0])
        if not mac:
            continue
        m = re.search(r"\{([0-9A-Fa-f-]{36})\}", parts[1])
        if not m:
            continue
        name = guids.get(m.group(1).lower())
        if name:
            name_to_mac[name.lower()] = mac
    return name_to_mac


def _run(cmd: list[str], timeout: float = 12.0) -> str:
    try:
        kw = {"capture_output": True, "text": True, "timeout": timeout}
        if IS_WINDOWS:
            kw["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
        r = subprocess.run(cmd, **kw)
        return r.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _gateway_for(iface_name: str) -> str | None:
    """Read the default gateway associated with one interface, without elevated rights.

    Returning any gateway for any interface is wrong twice over: it makes a virtual adapter
    look like it carries the default route, and it gives the wrong answer when two adapters
    are up. Only the block that follows this adapter's own header is considered.
    """
    if IS_WINDOWS:
        out = _run(["ipconfig"])
        current = ""
        for line in out.splitlines():
            if line.strip().lower().startswith(("ethernet adapter", "wireless lan adapter",
                                                "unknown adapter", "tunnel adapter",
                                                "ethernet adapter")):
                current = line.strip()
                continue
            if "gateway" not in line.lower():
                continue
            if not current:
                continue
            if iface_name.strip().lower() not in current.lower():
                continue
            m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
            if m and not m.group(1).startswith("0."):
                return m.group(1)
        return None
    out = _run(["ip", "route", "show", "default"])
    for line in out.splitlines():
        m = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3}).*dev (\S+)", line)
        if m and m.group(2) == iface_name:
            return m.group(1)
    return None


def list_interfaces() -> list[Interface]:
    """Enumerate IPv4 interfaces, marking the ones that are not a physical LAN."""
    found: list[Interface] = []

    if IS_WINDOWS:
        out = _run(["ipconfig"])
        header = ""
        addr = prefix = None
        for line in out.splitlines():
            low = line.lower()
            if "adapter" in low and line.endswith(":"):
                header = line.strip().rstrip(":")
                addr = prefix = None
                continue
            m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s*\(?.*?(\d{1,3}(?:\.\d{1,3}){3})", line)
            if "IPv4" in line:
                m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                if m:
                    addr = m.group(1)
                    mm = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s*$", line)
                    if mm and mm.group(1) != addr:
                        try:
                            prefix = ip_network(f"0.0.0.0/{mm.group(1)}", strict=False).prefixlen
                        except ValueError:
                            prefix = 24
            if addr and prefix is None and header:
                prefix = 24  # safest assumption if the mask line was unparsable
            if addr and prefix and header:
                low_head = header.lower()
                virt = any(m in low_head for m in VIRTUAL_MARKERS)
                found.append(Interface(
                    name=header,
                    address=addr,
                    prefix=prefix,
                    gateway=None,
                    is_virtual=virt,
                    description=header,
                ))
                addr = prefix = None
    else:
        out = _run(["ip", "-o", "-4", "addr", "show"])
        for line in out.splitlines():
            m = re.match(r"\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
            if m:
                name = m.group(1)
                found.append(Interface(
                    name=name,
                    address=m.group(2),
                    prefix=int(m.group(3)),
                    gateway=None,
                    is_virtual=any(v in name.lower() for v in VIRTUAL_MARKERS) or name == "lo",
                    description=name,
                ))

    # Attach MAC addresses and re-classify: an adapter whose OUI belongs to a hypervisor is
    # virtual even when Windows gave it an ordinary-looking name (VirtualBox's host-only NIC
    # shows up as "Ethernet adapter Ethernet 2" with no hint in the name).
    macs = _iface_macs()
    for i in found:
        short = i.name.split("adapter")[-1].strip().lower()
        for name_key, mac in macs.items():
            if short and (short == name_key or short in name_key or name_key in short):
                i.mac = mac
                break
        if i.mac:
            # OUI is the first three octets. Taking only two silently misses every entry,
            # which is why VirtualBox's 0a:00:27 adapter stayed classified as physical.
            oui = ":".join(i.mac.split(":")[:3])
            if oui in VIRTUAL_OUI:
                i.is_virtual = True
                i.description = f"{i.description} [{VIRTUAL_OUI[oui]}]"

    for i in found:
        i.gateway = _gateway_for(i.name)

    # de-duplicate by address, preferring the non-virtual entry
    seen: dict[str, Interface] = {}
    for i in found:
        prev = seen.get(i.address)
        if prev is None or (prev.is_virtual and not i.is_virtual):
            seen[i.address] = i
    return list(seen.values())


class NoLANSuitable(Exception):
    """Raised when no physical LAN interface can be identified."""


def pick_lan(include_virtual: bool = False) -> Interface:
    """Choose the physical LAN interface. Refuses rather than guessing (spec §9.1)."""
    ifaces = list_interfaces()
    candidates = [
        i for i in ifaces
        if i.address != "127.0.0.1"
        and not ip_address(i.address).is_loopback
        and (include_virtual or not i.is_virtual)
    ]
    if not candidates:
        virtuals = ", ".join(f"{i.name} ({i.address})" for i in ifaces) or "none"
        raise NoLANSuitable(
            "No physical LAN interface found. Only virtual adapters are present "
            f"({virtuals}). Connect to the network you want to inspect, or pass "
            "--include-virtual if you really mean to scan a virtual network."
        )

    # Prefer the interface that carries the default gateway, then the one with the most
    # addressable hosts, then a wired adapter over a wireless one.
    def score(i: Interface) -> tuple:
        return (
            1 if i.gateway else 0,
            i.network.num_addresses if is_private_net(i.network) else 0,
            1 if "wi-fi" in i.name.lower() else 0,
        )

    candidates.sort(key=score, reverse=True)
    chosen = candidates[0]
    if not is_private_net(chosen.network):
        raise NoLANSuitable(
            f"The only usable interface ({chosen.name}, {chosen.address}/{chosen.prefix}) "
            "is not on a private network. LanGuard only inspects private LAN ranges."
        )
    return chosen


# ----------------------------------------------------------------------------- ARP / neighbours

@dataclass
class ArpEntry:
    ip: str
    mac: str
    source: str


def read_arp_table() -> list[ArpEntry]:
    """Read the local ARP / neighbour table. No privileges, no packets sent."""
    entries: list[ArpEntry] = []
    if IS_WINDOWS:
        out = _run(["arp", "-a"])
        iface_ip = None
        for line in out.splitlines():
            m = re.search(r"Interface:\s*(\d{1,3}(?:\.\d{1,3}){3})", line)
            if m:
                iface_ip = m.group(1)
                continue
            m = re.match(r"\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F-]{17})\s+(\S+)", line)
            if m:
                mac = norm_mac(m.group(2))
                if not mac:
                    continue
                if m.group(3).lower() in ("ff-ff-ff-ff-ff-ff", "static"):
                    # static entries are usually gateway/static reservations: keep them
                    entries.append(ArpEntry(m.group(1), mac, "arp-static"))
                else:
                    entries.append(ArpEntry(m.group(1), mac, "arp"))
        return entries

    try:
        with open("/proc/net/arp", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 4:
                    mac = norm_mac(parts[3])
                    if mac:
                        entries.append(ArpEntry(parts[0], mac, "arp"))
    except OSError:
        pass
    return entries


# ----------------------------------------------------------------------------- probing

def tcp_alive(ip: str, ports: tuple[int, ...] = PROBE_PORTS, timeout: float = 0.4) -> bool:
    """True if any probed TCP port accepts a connection. Catches hosts that block ICMP."""
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((ip, port)) == 0:
                    return True
        except OSError:
            continue
    return False


def icmp_alive(ip: str, timeout_ms: int = 400) -> bool:
    """ICMP echo. Uses the OS ping so it works without raw-socket privileges."""
    if IS_WINDOWS:
        out = _run(["ping", "-n", "1", "-w", str(timeout_ms), ip], timeout=3.0)
        return "TTL=" in out or "bytes=" in out
    out = _run(["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip], timeout=3.0)
    return "bytes from" in out


def open_ports(ip: str, ports=tuple(RISKY_PORTS) + PROBE_PORTS, timeout: float = 0.35) -> list[int]:
    """Connect-scan. Works unprivileged; a full SYN scan is not required for this purpose."""
    hits: list[int] = []
    def probe(p: int) -> None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((ip, p)) == 0:
                    hits.append(p)
        except OSError:
            pass
    with ThreadPoolExecutor(max_workers=32) as pool:
        list(pool.map(probe, ports))
    return sorted(hits)


# ----------------------------------------------------------------------------- inventory

@dataclass
class Device:
    ip: str
    mac: str | None
    state: str = "gone"          # active | idle | gone
    first_seen: str = ""
    last_seen: str = ""
    vendor: str = ""
    hostname: str = ""
    open_ports: list[int] = field(default_factory=list)
    risk: int = 0
    notes: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return self.mac or f"ip:{self.ip}"


class Inventory:
    """Append-only observation log, collapsed to the latest record per device.

    Persisting *every* observation (rather than overwriting a row) is what makes
    "whether they are active or not" answerable: a device that has been gone for a week still
    has its history and its last_seen.
    """

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or (app_dir() / "devices.jsonl")
        self._lock = threading.Lock()
        self.devices: dict[str, Device] = {}
        self.load()

    def load(self) -> None:
        self.devices.clear()
        if not self.path.exists():
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue  # a torn final line from a crash must not lose the file
                    self._apply(rec)
        except OSError:
            pass
        # Deduplicate here, not only in mark_absent: a device first seen without a MAC keeps an
        # `ip:` record in the log, and once its MAC is learned it gains a second key. Both then
        # describe one machine, and the stale entry surfaced as a duplicate row (the same host
        # listed twice, once active with a MAC and once without).
        self._dedupe_by_mac()

    def _dedupe_by_mac(self) -> None:
        mac_by_ip = {d.ip: d.mac for d in self.devices.values() if d.mac}
        for key in [k for k, d in self.devices.items()
                    if k.startswith("ip:") and d.ip in mac_by_ip]:
            del self.devices[key]

    def _apply(self, rec: dict) -> None:
        mac = rec.get("mac")
        ip = rec.get("ip", "")
        key = mac or f"ip:{ip}"
        dev = self.devices.get(key)
        if dev is None:
            dev = Device(ip=ip, mac=mac)
            dev.first_seen = rec.get("first_seen") or rec.get("seen_at") or utcnow()
            self.devices[key] = dev
        dev.ip = ip or dev.ip
        dev.last_seen = rec.get("seen_at") or dev.last_seen
        dev.state = rec.get("state", dev.state)
        if rec.get("vendor"):
            dev.vendor = rec["vendor"]
        if rec.get("hostname"):
            dev.hostname = rec["hostname"]
        if rec.get("open_ports") is not None:
            dev.open_ports = list(rec["open_ports"])
        if rec.get("risk") is not None:
            dev.risk = int(rec["risk"])
        if rec.get("notes"):
            for n in rec["notes"]:
                if n not in dev.notes:
                    dev.notes.append(n)

    def observe(self, dev: Device) -> None:
        rec = {
            "seen_at": utcnow(),
            "first_seen": dev.first_seen or utcnow(),
            "ip": dev.ip,
            "mac": dev.mac,
            "state": dev.state,
            "vendor": dev.vendor,
            "hostname": dev.hostname,
            "open_ports": dev.open_ports,
            "risk": dev.risk,
            "notes": dev.notes,
        }
        with self._lock:
            self._apply(rec)
            try:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec) + "\n")
            except OSError:
                pass  # a full disk must not abort a scan that already succeeded

    def mark_absent(self, seen_keys: set[str]) -> list[Device]:
        """Flip devices NOT observed in this scan to `gone`, preserving their last_seen.

        Also drops an IP-keyed record when a MAC-keyed record exists for the same address: a
        device first seen without a MAC gets a different key once its MAC is learned, and both
        records then describe one machine - the stale one showed up as a phantom 'gone' entry
        for this very host.
        """
        mac_by_ip = {d.ip: d.mac for d in self.devices.values() if d.mac}
        for key in [k for k, d in self.devices.items()
                    if k.startswith("ip:") and d.ip in mac_by_ip]:
            del self.devices[key]

        changed = []
        for key, dev in self.devices.items():
            if key in seen_keys:
                continue
            if dev.state in ("active", "idle"):
                dev.state = "gone"
                changed.append(dev)
        if changed:
            self._persist_state(changed)
        return changed

    def _persist_state(self, devices: list[Device]) -> None:
        """Append a state-only record for each device, so the transition is durable.

        Written as a normal observation with its existing last_seen, not a fresh timestamp:
        the point of 'gone' is that nothing was heard from the device.
        """
        with self._lock:
            try:
                with open(self.path, "a", encoding="utf-8") as f:
                    for dev in devices:
                        f.write(json.dumps({
                            "seen_at": dev.last_seen,
                            "first_seen": dev.first_seen,
                            "ip": dev.ip,
                            "mac": dev.mac,
                            "state": "gone",
                            "vendor": dev.vendor,
                            "hostname": dev.hostname,
                            "open_ports": dev.open_ports,
                            "risk": dev.risk,
                            "notes": dev.notes,
                        }) + "\n")
            except OSError:
                pass

    def all(self) -> list[Device]:
        return sorted(self.devices.values(), key=lambda d: (d.state == "gone", d.ip))
