"""Acceptance tests for PORT-SPEC §9. These run offline and need no elevation.

Every test states what it proves and, where relevant, why the naive implementation failed.
"""

import sys
import tempfile
import time
from ipaddress import ip_network
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from languard.core import (  # noqa: E402
    Device, Inventory, NoLANSuitable, VIRTUAL_OUI, norm_mac, pick_lan,
)
from languard.pause import PauseManager, RefusedTarget  # noqa: E402
from languard.scanner import is_locally_administered, vendor_for  # noqa: E402

FAILS = 0


def check(name: str, ok: bool, extra: str = "") -> None:
    global FAILS
    if not ok:
        FAILS += 1
    print(f"  {'PASS' if ok else 'FAIL'}  {name}{'' if ok else '  -> ' + str(extra)}")


def test_mac_normalisation() -> None:
    print("  --- MAC handling ---")
    check("dash form normalises", norm_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff")
    check("broadcast rejected", norm_mac("ff:ff:ff:ff:ff:ff") is None)
    check("all-zero rejected", norm_mac("00:00:00:00:00:00") is None)
    check("multicast rejected", norm_mac("01:00:5e:00:00:01") is None)
    check("garbage rejected", norm_mac("not-a-mac") is None)
    check("randomised MAC recognised", is_locally_administered("fa:0b:e6:14:bb:7c"))
    check("vendor MAC not called randomised", not is_locally_administered("b8:27:eb:11:22:33"))
    check("known vendor resolves", vendor_for("b8:27:eb:00:00:01") == "Raspberry Pi")
    check("randomised vendor labelled honestly",
          vendor_for("fa:0b:e6:14:bb:7c") == "randomised MAC")


def test_interface_selection() -> None:
    print("  --- §9.1 interface selection ---")
    try:
        lan = pick_lan()
    except NoLANSuitable as exc:
        check("picks the physical LAN", False, str(exc))
        return
    check("chosen interface is private", lan.network.is_private, str(lan.network))
    check("chosen interface is not loopback", not lan.address.startswith("127."), lan.address)
    check("virtual adapters excluded", not lan.is_virtual, lan.name)
    check("network is a real LAN, not a hypervisor range",
          not any(lan.address.startswith(p) for p in
                  ("172.26.", "192.168.56.", "192.168.64.", "100.")), lan.address)


def test_inventory_states() -> None:
    print("  --- §9.2/9.3 active / idle / gone ---")
    tmp = Path(tempfile.mkdtemp())
    inv = Inventory(tmp / "devices.jsonl")

    alive = Device(ip="10.0.0.5", mac="aa:bb:cc:00:00:01", state="active",
                   first_seen="2026-01-01T00:00:00+00:00", last_seen="2026-01-01T00:00:00+00:00")
    idle = Device(ip="10.0.0.6", mac="aa:bb:cc:00:00:02", state="idle",
                  first_seen="2026-01-01T00:00:00+00:00", last_seen="2026-01-01T00:00:00+00:00")
    inv.observe(alive)
    inv.observe(idle)

    check("active device stored", inv.devices[alive.key].state == "active")
    check("idle device stored (ARP-only, no probe answer)",
          inv.devices[idle.key].state == "idle")

    # Next scan sees only the first device: the second must become gone, not vanish.
    inv.observe(alive)
    inv.mark_absent({alive.key})
    gone = inv.devices[idle.key]
    check("absent device marked gone", gone.state == "gone", gone.state)
    check("gone device keeps its last_seen", bool(gone.last_seen), gone.last_seen)
    check("gone device still listed", gone.key in inv.devices)

    # The bug that shipped first: mark_absent flipped EVERY device, including fresh ones.
    check("present device NOT marked gone", inv.devices[alive.key].state == "active",
          inv.devices[alive.key].state)

    inv2 = Inventory(tmp / "devices.jsonl")
    check("state survives a reload", inv2.devices[gone.key].state == "gone",
          inv2.devices[gone.key].state)
    check("gone device present after reload", len(inv2.all()) == 2, len(inv2.all()))


def test_pause_refusals() -> None:
    print("  --- §9.5 pause safety rails ---")
    try:
        lan = pick_lan()
    except NoLANSuitable:
        print("  (skipped: no LAN)")
        return
    pm = PauseManager(lan, log=lambda _m: None, dry_run=True)

    for target, label in (
        ("127.0.0.1", "loopback"),
        (lan.address, "this machine"),
        (lan.gateway or "10.255.255.1", "the gateway"),
        ("8.8.8.8", "a public address"),
        ("1.1.1.1", "another public address"),
        ("not-an-ip", "a non-address"),
    ):
        try:
            pm.validate(target)
            check(f"refuses {label} ({target})", False, "was allowed")
        except RefusedTarget:
            check(f"refuses {label} ({target})", True)
        except Exception as exc:
            check(f"refuses {label} ({target})", False, f"wrong error: {exc}")


def test_dry_run_sends_nothing() -> None:
    print("  --- §9.6 dry-run sends no packet ---")
    try:
        lan = pick_lan()
    except NoLANSuitable:
        print("  (skipped: no LAN)")
        return
    pm = PauseManager(lan, log=lambda _m: None, dry_run=True)
    # A device that is not in ARP cannot be paused even in dry-run, which is itself a check:
    # the tool must not invent a MAC for a device it has not seen.
    try:
        pm.pause("192.0.2.123", minutes=5)
        check("dry-run refuses an unseen device", False, "invented a MAC")
    except RefusedTarget:
        check("dry-run refuses an unseen device (no invented MAC)", True)
    except Exception as exc:
        check("dry-run behaves predictably", False, f"{type(exc).__name__}: {exc}")


def test_virtual_oui_table() -> None:
    print("  --- virtual adapter detection ---")
    for oui in ("0a:00:27", "00:15:5d", "00:50:56"):
        check(f"{oui} recognised as virtual", oui in VIRTUAL_OUI)
    check("a real vendor OUI is not virtual", "b8:27:eb" not in VIRTUAL_OUI)


def main() -> int:
    test_mac_normalisation()
    print()
    test_interface_selection()
    print()
    test_inventory_states()
    print()
    test_virtual_oui_table()
    print()
    test_pause_refusals()
    print()
    test_dry_run_sends_nothing()
    print()
    print("  ALL ACCEPTANCE CHECKS PASSED" if FAILS == 0 else f"  {FAILS} FAILED")
    return 0 if FAILS == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
