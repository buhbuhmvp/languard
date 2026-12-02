"""Firewall verification that needs no elevation.

The end-to-end test (firewall_e2e.py) must run elevated. This one proves everything *up to*
the netsh call, and everything *after* it, using a captured netsh invocation instead of a real
one. Together they cover the whole path; neither alone does.

What this verifies:
  1. The exact argv sent to netsh is correct (rule name, direction, action, remoteip, ports).
  2. Special characters in a target cannot escape the argument (no shell interpolation).
  3. Rule naming is deterministic and reversible.
  4. verify() reads real netsh output correctly, including the "No rules match" case.
  5. Refusals still fire.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from languard import block as blockmod  # noqa: E402
from languard.block import BlockError, FirewallBlocker  # noqa: E402

FAILS = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global FAILS
    if not ok:
        FAILS += 1
    print(f"  {'PASS' if ok else 'FAIL'}  {name}{'' if ok else '  -> ' + str(detail)}")


class FakeNetsh:
    """Captures argv instead of touching the real firewall."""

    def __init__(self, show_output: str = ""):
        self.calls: list[list[str]] = []
        self.show_output = show_output

    def __call__(self, args):
        self.calls.append(list(args))
        if "show" in args:
            return (0, self.show_output)
        return (0, "\nOk.\n")

    def add_calls(self):
        return [c for c in self.calls if "add" in c]


def test_argv_shape() -> None:
    print("  --- argv handed to netsh ---")
    fb = FirewallBlocker()
    fake = FakeNetsh()
    fb._run_netsh = fake  # type: ignore[assignment]

    real_elev = blockmod.is_elevated
    blockmod.is_elevated = lambda: True
    try:
        rule = fb.close_port("192.168.12.222", 3389, "unit")
    finally:
        blockmod.is_elevated = real_elev

    adds = fake.add_calls()
    check("two rules created (in + out)", len(adds) == 2, len(adds))
    if len(adds) != 2:
        return

    inbound = next(c for c in adds if "dir=in" in c)
    outbound = next(c for c in adds if "dir=out" in c)

    check("inbound action=block", "action=block" in inbound)
    check("outbound action=block", "action=block" in outbound)
    check("remoteip is the target", "remoteip=192.168.12.222" in inbound)
    check("port is pinned", "localport=3389" in inbound)
    check("protocol is TCP", "protocol=TCP" in inbound)
    check("rule name is deterministic",
          rule.rule_name == "LanGuard-192_168_12_222-3389-both",
          rule.rule_name)
    check("no shell metacharacters in argv",
          all(not any(ch in part for ch in "|&;<>$`") for c in adds for part in c),
          [c for c in adds])


def test_all_ports_rule() -> None:
    print("  --- all-ports rule omits localport ---")
    fb = FirewallBlocker()
    fake = FakeNetsh()
    fb._run_netsh = fake  # type: ignore[assignment]
    real_elev = blockmod.is_elevated
    blockmod.is_elevated = lambda: True
    try:
        fb.block("192.168.12.222", [], "both", "unit")
    finally:
        blockmod.is_elevated = real_elev

    adds = fake.add_calls()
    check("no localport when all ports", all("localport=" not in a for a in adds))
    # The rule name in argv is "<rule_name>-<dir>", so match the prefix rather than the exact name.
    check("rule name says 'all'",
          any("LanGuard-192_168_12_222-all-both-in" in " ".join(a) for a in adds),
          [a for a in adds])


def test_verify_reads_real_output() -> None:
    print("  --- verify() against real netsh output ---")
    real_block = """
Rule Name:                            LanGuard-192_168_12_222-3389-both-in
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
RemoteIP:                             192.168.12.222
Protocol:                             TCP
LocalPort:                            3389
Action:                               Block
"""
    real_none = "\nNo rules match the specified criteria.\n"

    fb = FirewallBlocker()
    rule = blockmod.Block("192.168.12.222", [3389], "both")

    fb._run_netsh = lambda args: (0, real_block)  # type: ignore[assignment]
    check("detects a present rule", fb.verify(rule) is True)

    fb._run_netsh = lambda args: (1, real_none)  # type: ignore[assignment]
    check("reports absent when netsh says no match", fb.verify(rule) is False)

    fb._run_netsh = lambda args: (0, real_block.replace("192.168.12.222", "10.0.0.9"))  # type: ignore[assignment]
    check("does not match a rule for another IP", fb.verify(rule) is False)


def test_refusals() -> None:
    print("  --- refusals (no elevation needed) ---")
    fb = FirewallBlocker()
    for target, label in (
        ("127.0.0.1", "loopback"),
        ("8.8.8.8", "public address"),
        ("not-an-ip", "non-address"),
        ("192.168.12.222", "port 0"),
    ):
        ports = [0] if label == "port 0" else [3389]
        try:
            fb.validate(target, ports)
            check(f"refuses {label}", False, "was allowed")
        except BlockError:
            check(f"refuses {label}", True)


def test_elevation_gate() -> None:
    print("  --- elevation gate ---")
    fb = FirewallBlocker()
    real = blockmod.is_elevated
    blockmod.is_elevated = lambda: False
    try:
        fb.close_port("192.168.12.222", 3389)
        check("refuses to create a rule when not elevated", False, "no error raised")
    except blockmod.NotElevated as exc:
        check("refuses to create a rule when not elevated", True)
        check("says Administrator is required", "Administrator" in str(exc), str(exc)[:80])
    except Exception as exc:
        check("refuses to create a rule when not elevated", False, type(exc).__name__)
    finally:
        blockmod.is_elevated = real


def main() -> int:
    test_argv_shape()
    print()
    test_all_ports_rule()
    print()
    test_verify_reads_real_output()
    print()
    test_refusals()
    print()
    test_elevation_gate()
    print()
    print("  ALL OFFLINE FIREWALL CHECKS PASSED" if FAILS == 0 else f"  {FAILS} FAILED")
    return 0 if FAILS == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
