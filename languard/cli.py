"""LanGuard command line.

Every command prints one line per device/finding on stdout and puts detail behind -v, so it can
be piped. `--json` emits machine-readable output for scripting.
"""

from __future__ import annotations

import argparse
import json
import sys

from .core import APP, VERSION, Inventory, NoLANSuitable, pick_lan, app_dir
from .pause import (
    DEFAULT_MINUTES, MAX_MINUTES, PauseError, PauseManager, PrivilegeError, RefusedTarget,
    have_raw_socket,
)
from .scanner import SEVERITY_ORDER, Scanner

BANNER = f"""{APP} {VERSION} - firewall and threat detection for one LAN

Pause Internet blocks a device's access to the internet by answering its ARP request for the
gateway. It does NOT remove the device from the network: it can still reach other LAN devices,
and a reboot clears it. Treat it as a deterrent, not enforcement.
"""


def _print_devices(devices, as_json: bool) -> None:
    if as_json:
        print(json.dumps([d.__dict__ for d in devices], indent=1, default=str))
        return
    print(f"{'STATE':<8} {'IP':<16} {'MAC':<18} {'VENDOR':<22} {'LAST SEEN':<20} PORTS")
    for d in devices:
        ports = ",".join(str(p) for p in d.open_ports) or "-"
        print(f"{d.state:<8} {d.ip:<16} {str(d.mac or '-'):<18} "
              f"{(d.vendor or '-')[:22]:<22} {d.last_seen[:19]:<20} {ports}")
    counts = {}
    for d in devices:
        counts[d.state] = counts.get(d.state, 0) + 1
    print()
    print("  " + "  ".join(f"{k}={v}" for k, v in sorted(counts.items())))


def _print_findings(findings, as_json: bool) -> None:
    if as_json:
        print(json.dumps([f.to_dict() for f in findings], indent=1))
        return
    if not findings:
        print("  no findings")
        return
    for f in findings:
        print(f"  [{f.severity.upper():<8} {f.confidence:<9}] {f.title}")
        print(f"      device: {f.device_key}")
        print(f"      why:    {f.detail[:160]}")


def cmd_devices(args) -> int:
    inv = Inventory()
    devices = inv.all()
    if not devices:
        print("  no devices known yet. Run: languard scan")
        return 0
    _print_devices(devices, args.json)
    return 0


def cmd_scan(args) -> int:
    try:
        lan = pick_lan(include_virtual=args.include_virtual)
    except NoLANSuitable as exc:
        print(f"  cannot scan: {exc}", file=sys.stderr)
        return 2
    print(f"  LAN: {lan.name}  {lan.address}/{lan.prefix}  gateway {lan.gateway or '-'}")
    inv = Inventory()
    sc = Scanner(lan, inv, log=lambda m: print(f"  {m}", file=sys.stderr) if args.verbose else None)
    devices, findings = sc.run(sweep=not args.no_sweep, port_scan=not args.no_ports)
    _print_devices(devices, args.json)
    if not args.json:
        print()
        print(f"  findings: {len(findings)}")
        _print_findings(findings, False)
    return 0


def cmd_pause(args) -> int:
    try:
        lan = pick_lan(include_virtual=args.include_virtual)
    except NoLANSuitable as exc:
        print(f"  {exc}", file=sys.stderr)
        return 2
    pm = PauseManager(lan, log=lambda m: print(f"  {m}", file=sys.stderr), dry_run=args.dry_run)
    try:
        p = pm.pause(args.target, minutes=args.minutes, reason=args.reason or "")
    except RefusedTarget as exc:
        print(f"  refused: {exc}", file=sys.stderr)
        return 3
    except PrivilegeError as exc:
        print(f"  cannot pause: {exc}", file=sys.stderr)
        return 4
    except PauseError as exc:
        print(f"  error: {exc}", file=sys.stderr)
        return 5
    if args.dry_run:
        print(f"  dry-run: would pause {p.target_ip} for {args.minutes} min (no packets sent)")
    else:
        print(f"  paused {p.target_ip} ({p.target_mac}) until {p.expires}")
    print("  note: this blocks internet access only. The device remains on the LAN.")
    return 0


def cmd_resume(args) -> int:
    try:
        lan = pick_lan(include_virtual=args.include_virtual)
    except NoLANSuitable as exc:
        print(f"  {exc}", file=sys.stderr)
        return 2
    pm = PauseManager(lan, log=lambda m: print(f"  {m}", file=sys.stderr), dry_run=args.dry_run)
    if args.all:
        pm.stop_all()
        print("  resumed all paused devices")
        return 0
    if not args.target:
        print("  name a target, or pass --all", file=sys.stderr)
        return 3
    ok = pm.resume(args.target)
    print(f"  {'resumed ' + args.target if ok else 'nothing was paused for ' + args.target}")
    return 0 if ok else 1


def cmd_scan_files(args) -> int:
    from pathlib import Path
    from .filescan import FileScanner, HashBlacklist
    target = Path(args.path).expanduser()
    if not target.exists():
        print(f"  no such path: {target}", file=sys.stderr)
        return 2
    bl = HashBlacklist()
    sc = FileScanner(blacklist=bl)
    if target.is_file():
        findings = sc.scan_file(target)
    else:
        findings = sc.scan_tree(target)
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=1))
        return 0
    print(f"  scanned {sc.scanned} files, {len(findings)} findings")
    for f in findings:
        print(f"  [{f.severity.upper():<8} {f.confidence:<9}] {f.title}")
        print(f"      {f.path}")
        print(f"      {f.detail[:160]}")
    if sc.skipped:
        print(f"  skipped {len(sc.skipped)}")
        for p, why in sc.skipped[:10]:
            print(f"      {p}: {why}")
    return 0


def cmd_audit(args) -> int:
    path = app_dir() / "audit.jsonl"
    if not path.exists():
        print("  no audit records yet")
        return 0
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for line in lines[-args.tail:]:
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        print(f"  {rec.get('at','')[:19]}  {rec.get('action',''):<8} "
              f"{rec.get('target_ip','')}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="languard", description=BANNER,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"{APP} {VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("devices", help="list the device inventory")
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=cmd_devices)

    s = sub.add_parser("scan", help="discover devices and run checks")
    s.add_argument("--json", action="store_true")
    s.add_argument("--no-sweep", action="store_true", help="ARP table only, send no probes")
    s.add_argument("--no-ports", action="store_true", help="skip port scanning")
    s.add_argument("--include-virtual", action="store_true")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(func=cmd_scan)

    pa = sub.add_parser("pause", help="block one device's internet access")
    pa.add_argument("target", help="IP address on this LAN")
    pa.add_argument("--minutes", type=int, default=DEFAULT_MINUTES)
    pa.add_argument("--reason", default="")
    pa.add_argument("--dry-run", action="store_true")
    pa.add_argument("--include-virtual", action="store_true")
    pa.set_defaults(func=cmd_pause)

    r = sub.add_parser("resume", help="restore internet access")
    r.add_argument("target", nargs="?", default="")
    r.add_argument("--all", action="store_true")
    r.add_argument("--dry-run", action="store_true")
    r.add_argument("--include-virtual", action="store_true")
    r.set_defaults(func=cmd_resume)

    sf = sub.add_parser("scan-files", help="signature and hash scan of an explicit folder")
    sf.add_argument("path")
    sf.add_argument("--json", action="store_true")
    sf.set_defaults(func=cmd_scan_files)

    a = sub.add_parser("audit", help="show the audit log")
    a.add_argument("--tail", type=int, default=20)
    a.set_defaults(func=cmd_audit)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\n  interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
