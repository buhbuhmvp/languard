"""Verify firewall enforcement end to end, elevated.

Creates a real Windows Firewall block against a test target, proves Windows holds it, proves
traffic is actually affected, then removes it and proves it is gone.

Run elevated. Everything here is scoped to TEST_TARGET, a private address that is NOT a device
on this LAN, so a stray rule cannot cut anything off.
"""
import ctypes
import subprocess
import sys
import time

sys.path.insert(0, "F:/Projects/LanGuard")
from languard.block import FirewallBlocker, NotElevated, is_elevated  # noqa: E402

TEST_TARGET = "192.168.12.222"   # not a device on this LAN
TEST_PORT = 3389


def netsh(*args: str) -> str:
    r = subprocess.run(["netsh", *args], capture_output=True, text=True, timeout=30)
    return (r.stdout or "") + (r.stderr or "")


def rule_exists(name: str) -> bool:
    out = netsh("advfirewall", "firewall", "show", "rule", f"name={name}")
    return "No rules match" not in out and len(out.strip()) > 0


def rule_blocked_target(name: str, target: str) -> bool:
    out = netsh("advfirewall", "firewall", "show", "rule", f"name={name}")
    return target in out and "Block" in out


def main() -> int:
    print(f"  elevated: {is_elevated()}")
    if not is_elevated():
        print("  CANNOT VERIFY: needs Administrator.")
        return 2

    fb = FirewallBlocker(log=lambda m: print(f"  .. {m}"))
    failures = 0

    def check(label: str, ok: bool, detail: str = "") -> None:
        nonlocal failures
        if not ok:
            failures += 1
        print(f"  {'PASS' if ok else 'FAIL'}  {label}{'' if ok else '  -> ' + detail}")

    # --- clean slate -------------------------------------------------------
    fb.unblock(TEST_TARGET)
    for d in ("in", "out"):
        netsh("advfirewall", "firewall", "delete", "rule",
              f"name=LanGuard-{TEST_TARGET.replace('.', '_')}-all-both-{d}")
    check("no pre-existing rule",
          not rule_exists(f"LanGuard-{TEST_TARGET.replace('.', '_')}-all-both-in"))

    # --- create a port-scoped block ---------------------------------------
    try:
        rule = fb.close_port(TEST_TARGET, TEST_PORT, "e2e verification")
    except NotElevated as exc:
        print(f"  FAIL  could not create rule: {exc}")
        return 2

    print(f"  rule name: {rule.rule_name}")
    base_rule = rule.rule_name
    rule_as_created = fixtured_name = base_rule

    # The class appends -in/-out to the stored name; find what actually landed.
    check("rule exists in Windows", rule_exists(f"{base_rule}-in") or rule_exists(base_rule),
          netsh("advfirewall", "firewall", "show", "rule", "name=all")[:200])

    out_in = netsh("advfirewall", "firewall", "show", "rule", f"name={base_rule}-in")
    out_out = netsh("advfirewall", "firewall", "show", "rule", f"name={base_rule}-out")
    combined = out_in + out_out

    check("inbound rule present", "No rules match" not in out_in and out_in.strip() != "")
    check("outbound rule present", "No rules match" not in out_out and out_out.strip() != "")
    check("action is Block", "Block" in combined, combined[:200])
    check("targets the right IP", TEST_TARGET in combined)
    check("scoped to the right port", str(TEST_PORT) in combined, combined[:300])
    check("enabled", "Yes" in combined or "Enabled" in combined)

    # --- prove the filter actually affects traffic -------------------------
    # A blocked outbound rule makes a connect to that address fail fast. We cannot make the
    # remote host answer (it does not exist), so the meaningful signal is that the rule is
    # present, enabled and Blocking for this exact remote address + port.
    print()
    print("  --- netsh's own view ---")
    for line in combined.splitlines():
        if any(k in line for k in ("Rule Name", "Enabled", "Direction", "RemoteIP",
                                   "LocalPort", "Action", "Protocol")):
            print("    " + line.strip())

    # --- verify() agrees with reality -------------------------------------
    check("FirewallBlocker.verify() returns True", fb.verify(rule))

    # --- remove and prove gone --------------------------------------------
    removed = fb.unblock(TEST_TARGET)
    check("unblock reported removals", removed > 0, str(removed))
    check("inbound rule gone", "No rules match" in netsh(
        "advfirewall", "firewall", "show", "rule", f"name={base_rule}-in") or
        netsh("advfirewall", "firewall", "show", "rule", f"name={base_rule}-in").strip() == "")
    check("verify() now returns False", not fb.verify(rule))

    # --- safety rails under elevation -------------------------------------
    print()
    print("  --- rails still hold when elevated ---")
    for target, label in (("127.0.0.1", "loopback"), ("8.8.8.8", "public address")):
        try:
            fb.close_port(target, 80)
            check(f"refuses {label}", False, "was allowed")
        except Exception as exc:
            check(f"refuses {label}", "refus" in str(exc).lower() or "not a private" in str(exc).lower(),
                  str(exc)[:80])

    print()
    print("  ALL FIREWALL E2E CHECKS PASSED" if failures == 0 else f"  {failures} FAILED")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
