"""Everything about firewall enforcement that can be verified WITHOUT Administrator.

The one thing this cannot do is create a real rule - that needs an elevated token, and this
session is a filtered Administrator whose UAC prompt cannot be clicked. This file proves the
rest of the path so the only untested link is netsh itself.

Run: python tests/firewall_verifiable.py
"""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from languard import block as blockmod  # noqa: E402
from languard.block import BlockError, FirewallBlocker, NotElevated  # noqa: E402

FAILS = 0


def check(name, ok, detail=""):
    global FAILS
    if not ok:
        FAILS += 1
    print(f"  {'PASS' if ok else 'FAIL'}  {name}{'' if ok else '  -> ' + str(detail)}")


def netsh_read(*args):
    r = subprocess.run(["netsh", *args], capture_output=True, text=True, timeout=30)
    return (r.stdout or "") + (r.stderr or "")


class Fake:
    """Stands in for _run_netsh so no rule is created, while capturing the exact argv."""

    def __init__(self, show=""):
        self.calls = []
        self.show = show

    def __call__(self, args):
        self.calls.append(list(args))
        return (0, self.show) if "show" in args else (0, "\nOk.\n")


def main() -> int:
    print("=== what is verifiable without elevation ===")
    print()

    # 1. We can READ the firewall. This is what verify() relies on after a rule is created.
    out = netsh_read("advfirewall", "firewall", "show", "rule", "name=all", "dir=out")
    check("can read firewall rules (verify() depends on this)",
          "Rule Name" in out and len(out) > 1000, out[:120])

    out_none = netsh_read("advfirewall", "firewall", "show", "rule",
                          "name=LanGuard-definitely-no-such-rule")
    check("can distinguish 'no rules match'", "No rules match" in out_none, out_none[:80])

    # 2. The exact argv built for a real rule.
    print()
    fb = FirewallBlocker()
    fake = Fake()
    fb._run_netsh = fake
    real = blockmod.is_elevated
    blockmod.is_elevated = lambda: True
    try:
        rule = fb.close_port("192.168.12.222", 3389, "verification")
    finally:
        blockmod.is_elevated = real

    adds = [c for c in fake.calls if "add" in c]
    check("creates exactly two rules (in + out)", len(adds) == 2, len(adds))
    if len(adds) == 2:
        joined = [" ".join(a) for a in adds]
        check("inbound rule blocks", any("dir=in" in j and "action=block" in j for j in joined))
        check("outbound rule blocks", any("dir=out" in j and "action=block" in j for j in joined))
        check("remoteip is the target", all("remoteip=192.168.12.222" in j for j in joined))
        check("port pinned to 3389", all("localport=3389" in j for j in joined))
        check("protocol TCP", all("protocol=TCP" in j for j in joined))
        check("rule name deterministic",
              rule.rule_name == "LanGuard-192_168_12_222-3389-both", rule.rule_name)
        check("no shell metacharacters reachable",
              not any(ch in j for j in joined for ch in "|&;<>`"))

    # 3. verify() parses real netsh output correctly.
    print()
    sample = """
Rule Name:                            LanGuard-192_168_12_222-3389-both-in
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
RemoteIP:                             192.168.12.222
Protocol:                             TCP
LocalPort:                            3389
Action:                               Block
"""
    fb2 = FirewallBlocker()
    r = blockmod.Block("192.168.12.222", [3389], "both")
    fb2._run_netsh = lambda a: (0, sample)
    check("verify() true on real output", fb2.verify(r) is True)
    fb2._run_netsh = lambda a: (1, "\nNo rules match the specified criteria.\n")
    check("verify() false when absent", fb2.verify(r) is False)
    fb2._run_netsh = lambda a: (0, sample.replace("192.168.12.222", "10.9.9.9"))
    check("verify() false for a different IP", fb2.verify(r) is False)

    # 4. Refusals hold.
    print()
    fb3 = FirewallBlocker()
    for target, label in (("127.0.0.1", "loopback"), ("8.8.8.8", "public"),
                          ("nope", "non-address")):
        try:
            fb3.validate(target, [80])
            check(f"refuses {label}", False, "allowed")
        except BlockError:
            check(f"refuses {label}", True)
    try:
        fb3.validate("192.168.12.222", [0])
        check("refuses port 0", False, "allowed")
    except BlockError:
        check("refuses port 0", True)

    # 5. Elevation gate.
    print()
    real = blockmod.is_elevated
    blockmod.is_elevated = lambda: False
    try:
        fb3.close_port("192.168.12.222", 3389)
        check("refuses without elevation", False, "no error")
    except NotElevated as exc:
        check("refuses without elevation", True)
        check("message names Administrator", "Administrator" in str(exc))
    finally:
        blockmod.is_elevated = real

    print()
    print("=== result ===")
    if FAILS == 0:
        print("  ALL VERIFIABLE CHECKS PASSED")
        print()
        print("  NOT VERIFIED HERE (needs an elevated token):")
        print("    - that netsh actually creates the rule")
        print("    - that Windows shows the rule as enabled and blocking")
        print("    - that unblock removes it")
        print()
        print("  To close that gap, run from an elevated prompt:")
        print("    python tests/firewall_e2e.py")
    else:
        print(f"  {FAILS} FAILED")
    return 0 if FAILS == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
