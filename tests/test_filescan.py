"""Fixture-driven test of the file scanner. No network, no elevation needed.

Proves the honesty contract: an exact blacklist hit is `confirmed`, a signature match names the
pattern rather than the verdict, and a heuristic stays a `lead`.
"""
import hashlib
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from languard.filescan import FileScanner, HashBlacklist  # noqa: E402

FAILS = 0


def check(name: str, ok: bool, extra: str = "") -> None:
    global FAILS
    if not ok:
        FAILS += 1
    print(f"  {'PASS' if ok else 'FAIL'}  {name}{'' if ok else '  ' + extra}")


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="lg_fs_"))
    try:
        # 1. A synthetic signature hit. EICAR cannot be used here: real-time AV on this machine
        #    deletes it within half a second of creation (verified), so the scanner would be
        #    tested against a file that no longer exists. The encoded-PowerShell rule exercises
        #    the same code path with content Defender leaves alone.
        eicar = tmp / "suspicious.ps1"
        eicar.write_bytes(b"powershell -EncodedCommand " + b"A" * 120)

        # 2. A PE header hidden inside a .jpg must be flagged as executable-in-document.
        fake = tmp / "holiday.jpg"
        fake.write_bytes(b"MZ" + b"\x90" * 5000)

        # 3. An exact blacklist hash must be `confirmed`.
        known = tmp / "known-bad.bin"
        known.write_bytes(b"definitely-malicious-fixture-not-secret")
        bl = HashBlacklist(tmp / "bl.txt")
        bl.hashes.clear()
        bl.add(hashlib.sha256(known.read_bytes()).hexdigest())

        # 4. A benign file must produce nothing.
        clean = tmp / "notes.txt"
        clean.write_text("ordinary notes, nothing to see here\n", encoding="utf-8")

        # 5. Signature inside a zip must be found.
        zpath = tmp / "bundle.zip"
        with zipfile.ZipFile(zpath, "w") as z:
            z.writestr("inner/run.ps1",
                       "powershell -EncodedCommand " + "A" * 120)

        sc = FileScanner(blacklist=bl)
        sc.scan_tree(tmp)

        by_path = {}
        for f in sc.findings:
            by_path.setdefault(Path(f.path.split("!")[0]).name, []).append(f)

        entries = by_path.get("suspicious.ps1", [])
        check("signature hit detected",
              any(f.title.startswith("Signature:") for f in entries),
              f"titles were {[f.title for f in entries]}")
        check("signature hit is confirmed",
              any(f.confidence == "confirmed" for f in entries))
        check("finding names the pattern, not a verdict",
              all("infected" not in f.title.lower() for f in entries))

        jpg = by_path.get("holiday.jpg", [])
        check(".jpg with MZ header flagged",
              any("Executable content" in f.title for f in jpg))
        check("disguised executable is high severity",
              any(f.severity == "high" for f in jpg))

        kb = by_path.get("known-bad.bin", [])
        check("blacklist hash flagged", any("blacklist" in f.title.lower() for f in kb))
        check("blacklist hit is confirmed and critical",
              any(f.confidence == "confirmed" and f.severity == "critical" for f in kb))

        check("clean text file produced no findings", "notes.txt" not in by_path)

        zip_hits = [f for f in sc.findings if "bundle.zip!" in f.path]
        check("encoded PowerShell inside zip detected",
              any("Encoded" in f.title or "encoded" in f.title for f in zip_hits))

        # Honesty: heuristics must never be `confirmed`.
        heuristic = [f for f in sc.findings if "entropy" in f.title.lower()]
        check("entropy heuristic is a lead, not a verdict",
              all(f.confidence == "lead" for f in heuristic))

        print()
        print(f"  scanned {sc.scanned} files, {len(sc.findings)} findings, "
              f"{len(sc.skipped)} skipped")
        print()
        print("  ALL FILE-SCANNER CHECKS PASSED" if FAILS == 0 else f"  {FAILS} FAILED")
        return 0 if FAILS == 0 else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
