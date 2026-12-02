"""Cross-port parity check: every implementation must report the same inventory.

Run after a single scan by one port. Because all five share devices.jsonl, a parity failure
means one port's reader disagrees about the wire format - which is exactly the bug that made
the C# port silently read nothing (PascalCase vs snake_case field names).
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path("F:/Projects/LanGuard")
PY = "C:/Users/voodo/miniconda3/python.exe"
RUBY = "C:/Ruby34-x64/bin/ruby.exe"


def run(cmd, cwd=None, timeout=180):
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                           shell=isinstance(cmd, str))
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT"
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)


def parse_counts(text):
    """Pull the `active=N idle=N gone=N` summary line out of any port's output."""
    import re
    counts = {}
    for m in re.finditer(r"(active|idle|gone)=(\d+)", text):
        counts[m.group(1)] = int(m.group(2))
    return counts


def main() -> int:
    results = {}

    code, out = run([PY, "-m", "languard", "devices"], cwd=str(ROOT))
    results["python"] = (code, parse_counts(out), out.count("\n"))

    cs = ROOT / "csharp/bin/Debug/net10.0-windows/languard.exe"
    if cs.exists():
        code, out = run([str(cs), "devices"], cwd=str(ROOT / "csharp"))
        results["csharp"] = (code, parse_counts(out), out.count("\n"))
    else:
        results["csharp"] = (-1, {}, 0)

    cpp = ROOT / "cpp/build/languard.exe"
    if cpp.exists():
        code, out = run([str(cpp), "devices"], cwd=str(ROOT / "cpp"))
        results["cpp"] = (code, parse_counts(out), out.count("\n"))
    else:
        results["cpp"] = (-1, {}, 0)

    rust = ROOT / "rust/target/release/languard.exe"
    if rust.exists():
        code, out = run([str(rust), "devices"], cwd=str(ROOT / "rust"))
        results["rust"] = (code, parse_counts(out), out.count("\n"))
    else:
        results["rust"] = (-1, {}, 0)

    code, out = run([RUBY, "probe_engine.rb"], cwd=str(ROOT / "rails"))
    if "counts:" in out:
        raw = out.split("counts:", 1)[1].strip()
        try:
            counts = json.loads(raw)
        except json.JSONDecodeError:
            counts = {}
        # probe_engine.rb runs sweep:false, so it legitimately reports fewer 'active' than a
        # swept scan. Compare total devices instead of the state split, which a no-sweep run
        # cannot reproduce by design.
        results["rails"] = (code, {"total": sum(counts.values())}, out.count("\n"))
    else:
        results["rails"] = (code, {}, 0)

    print("  port        exit   active idle gone   verdict")
    print("  " + "-" * 56)
    failures = 0
    baseline = None
    for name, (code, counts, _lines) in results.items():
        if code == -1:
            print(f"  {name:<11} MISSING                        (binary not built)")
            continue
        verdict = "ok"
        if code != 0:
            verdict = f"exit {code}"
            failures += 1
        elif not counts:
            verdict = "no summary parsed"
            failures += 1
        elif "total" in counts:
            # A no-sweep probe: compare the device count it sees against the baseline total.
            if baseline and counts["total"] == sum(baseline.values()):
                verdict = "MATCH (count)"
            elif baseline:
                verdict = f"MISMATCH total {counts['total']}"
                failures += 1
            else:
                verdict = "count only"
            print(f"  {name:<11} {code:<6} {'-':<6} {'-':<4} {'-':<6} {verdict}")
            continue
        else:
            if baseline is None:
                baseline = counts
                verdict = "baseline"
            elif counts == baseline:
                verdict = "MATCH"
            else:
                verdict = f"MISMATCH {counts}"
                failures += 1
        print(f"  {name:<11} {code:<6} {counts.get('active','-'):<6} "
              f"{counts.get('idle','-'):<4} {counts.get('gone','-'):<6} {verdict}")

    print()
    if baseline:
        total = sum(baseline.values())
        print(f"  baseline inventory: {total} devices {baseline}")
    print()
    print("  ALL PORTS AGREE" if failures == 0 else f"  {failures} port(s) disagree")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
