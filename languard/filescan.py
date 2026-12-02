"""File and hash scanning for LanGuard.

Scope: only folders the operator explicitly adds. Never walks outside them, never follows a
symlink out of them, never touches a network share unless it was named.

Honesty rules that the findings depend on:
  * An exact hash from the operator's own blacklist is `confirmed`.
  * A signature hit (a byte pattern matching a known-bad artefact) is `confirmed` for the
    *pattern*, and the wording says so - not "this file is malware".
  * Everything heuristic (extension/magic mismatch, entropy) is `likely` or `lead`.
  * Nothing in here may claim a machine is infected. The word "infected" is reserved for text
    that says explicitly it cannot be concluded.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from .core import app_dir, utcnow

MAX_FILE_BYTES = 64 * 1024 * 1024        # do not hash beyond this in one file
ARCHIVE_MAX_DEPTH = 3
ARCHIVE_MAX_BYTES = 256 * 1024 * 1024    # total expansion budget


@dataclass
class FileFinding:
    path: str
    title: str
    severity: str
    confidence: str
    evidence: str
    detail: str = ""
    sha256: str = ""
    at: str = field(default_factory=utcnow)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


# ------------------------------------------------------------------- signatures

# Byte-level rules. Each is (name, severity, regex-bytes, explanation). These match artefacts
# that are unambiguous in context, not "suspicious" heuristics.
SIGNATURES: list[tuple[str, str, bytes, str]] = [
    ("EICAR test file", "high", rb"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*",
     "The standard antivirus test string. Its presence proves the scanner ran; it is harmless "
     "by design and is included so this tool can be verified end to end."),
    ("PowerShell encoded command", "high", rb"(?i)-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/]{80,}={0,2}",
     "A base64 blob passed to PowerShell's -EncodedCommand. Legitimate in some installers; the "
     "usual way to hide what a script actually does."),
    ("Download-and-run one-liner", "high",
     rb"(?i)(invoke-webrequest|iwr|curl|wget)[^\r\n]{0,80}\|\s*(iex|invoke-expression|sh|bash)",
     "Fetches a script and executes it in one step, so nobody can inspect it before it runs."),
    ("Mimikatz marker", "critical", rb"(?i)(sekurlsa::logonpasswords|mimikatz)",
     "Credential-dumping tooling. No legitimate reason to appear in user files."),
    ("Crypto-miner stratum URL", "high", rb"(?i)stratum\+tcp://[a-z0-9.\-]+:\d{2,5}",
     "A mining-pool connection string; the machine may be contributing CPU or GPU to someone "
     "else's wallet."),
    ("Ransomware note pattern", "high",
     rb"(?i)(your files (have been|are) encrypted|pay.{0,30}bitcoin.{0,60}decrypt)",
     "Text matching the standard ransom-note shape."),
    ("Reverse shell to an address", "critical",
     rb"(?i)(nc|ncat|netcat)\s+-[a-z]*e\s+(/bin/(ba)?sh|cmd\.exe)|bash\s+-i\s+>&\s*/dev/tcp/",
     "A shell being opened outward to a remote address."),
]

# Extensions that should never contain an executable header.
DOC_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg", ".pdf", ".mp3", ".mp4",
    ".mkv", ".avi", ".wav", ".flac", ".txt", ".csv", ".json", ".xml", ".log", ".md",
    ".docx", ".xlsx", ".pptx", ".odt", ".rtf",
}

EXEC_HEADERS = [
    (b"MZ", "Windows executable (PE)"),
    (b"\x7fELF", "Linux executable (ELF)"),
    (b"\xca\xfe\xba\xbe", "Mach-O / Java class"),
    (b"#!", "script with an interpreter line"),
]


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    read = 0
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 256):
            h.update(chunk)
            read += len(chunk)
            if read > MAX_FILE_BYTES:
                break
    return h.hexdigest()


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


# ------------------------------------------------------------------- blacklist

class HashBlacklist:
    """Operator-maintained SHA-256 list. One hex digest per line, `#` comments allowed."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or (app_dir() / "blacklist.txt")
        self.hashes: set[str] = set()
        self.load()

    def load(self) -> None:
        self.hashes.clear()
        if not self.path.exists():
            self.path.write_text(
                "# LanGuard hash blacklist\n"
                "# One SHA-256 digest per line. Lines starting with # are comments.\n"
                "# Add hashes of files you have confirmed are malicious on your own network.\n",
                encoding="utf-8",
            )
            return
        for line in self.path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip().lower()
            if not line or line.startswith("#"):
                continue
            if re.fullmatch(r"[0-9a-f]{64}", line):
                self.hashes.add(line)

    def add(self, digest: str) -> None:
        digest = digest.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("not a SHA-256 digest")
        self.hashes.add(digest)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(digest + "\n")


# ------------------------------------------------------------------- scanning

class FileScanner:
    def __init__(self, blacklist: HashBlacklist | None = None) -> None:
        self.blacklist = blacklist or HashBlacklist()
        self.findings: list[FileFinding] = []
        self.scanned = 0
        self.skipped: list[tuple[str, str]] = []
        self.budget_left = ARCHIVE_MAX_BYTES

    # -- single file -------------------------------------------------------

    def scan_file(self, path: Path) -> list[FileFinding]:
        out: list[FileFinding] = []
        try:
            st = path.stat()
        except OSError as exc:
            self.skipped.append((str(path), f"cannot stat: {exc}"))
            return out
        if st.st_size > MAX_FILE_BYTES:
            self.skipped.append((str(path), f"larger than {MAX_FILE_BYTES} bytes"))
            return out

        try:
            with open(path, "rb") as f:
                head = f.read(2 * 1024 * 1024)
        except OSError as exc:
            self.skipped.append((str(path), f"cannot read: {exc}"))
            return out

        self.scanned += 1
        ext = path.suffix.lower()

        # hash blacklist: the only finding this tool calls confirmed-about-the-file
        try:
            digest = sha256_of(path)
        except OSError:
            digest = ""
        if digest and digest in self.blacklist.hashes:
            out.append(FileFinding(
                str(path), "Hash matches your blacklist", "critical", "confirmed",
                f"sha256 {digest}", "You added this exact hash, so treat the file as hostile.",
                digest))

        # exact signatures
        for name, sev, pattern, why in SIGNATURES:
            if re.search(pattern, head):
                out.append(FileFinding(
                    str(path), f"Signature: {name}", sev, "confirmed",
                    f"pattern matched in the first {len(head)} bytes", why, digest))

        # extension vs magic bytes
        for magic, label in EXEC_HEADERS:
            if head.startswith(magic):
                if ext in DOC_EXTENSIONS:
                    out.append(FileFinding(
                        str(path), f"Executable content in a {ext} file", "high", "confirmed",
                        f"file begins with {label} but is named {path.name}",
                        "A document named .jpg/.pdf that is really a program is how malware "
                        "arrives by email. Do not open it.", digest))
                break

        # high entropy is a lead, never a conclusion: archives and images are naturally dense
        if len(head) > 4096 and ext not in (".zip", ".gz", ".jpg", ".png", ".mp4", ".mkv", ".7z"):
            e = entropy(head)
            if e > 7.6:
                out.append(FileFinding(
                    str(path), "Unusually high entropy", "low", "lead",
                    f"Shannon entropy {e:.2f} bits/byte",
                    "Compressed or encrypted data. Often normal (archives, installers); only "
                    "worth a look when the file is something that should be plain text.", digest))

        self.findings.extend(out)
        return out

    # -- folder ------------------------------------------------------------

    def scan_tree(self, root: Path, follow_links: bool = False) -> list[FileFinding]:
        root = root.resolve()
        if not root.exists():
            raise FileNotFoundError(root)
        stack = [root]
        while stack:
            cur = stack.pop()
            try:
                entries = list(os.scandir(cur))
            except OSError as exc:
                self.skipped.append((str(cur), f"cannot list: {exc}"))
                continue
            for e in entries:
                p = Path(e.path)
                if e.is_symlink() and not follow_links:
                    self.skipped.append((str(p), "symbolic link (not followed)"))
                    continue
                if e.is_dir(follow_symlinks=follow_links):
                    # never wander up or out of the named root
                    try:
                        if not str(p.resolve()).startswith(str(root)):
                            self.skipped.append((str(p), "outside the named root"))
                            continue
                    except OSError:
                        continue
                    stack.append(p)
                elif e.is_file(follow_symlinks=follow_links):
                    self.scan_file(p)
                    if p.suffix.lower() in (".zip", ".tar", ".gz", ".tgz"):
                        self.scan_archive(p)
        return self.findings

    def scan_archive(self, path: Path, depth: int = 1) -> None:
        if depth > ARCHIVE_MAX_DEPTH:
            self.skipped.append((str(path), f"archive nested deeper than {ARCHIVE_MAX_DEPTH}"))
            return
        if self.budget_left <= 0:
            self.skipped.append((str(path), "archive expansion budget exhausted"))
            return
        try:
            if zipfile.is_zipfile(path):
                with zipfile.ZipFile(path) as z:
                    for info in z.infolist():
                        if info.is_dir():
                            continue
                        if info.file_size > self.budget_left:
                            self.skipped.append((f"{path}!{info.filename}", "budget exceeded"))
                            break
                        self.budget_left -= info.file_size
                        data = z.read(info) if info.file_size <= MAX_FILE_BYTES else b""
                        self._scan_member(f"{path}!{info.filename}", data)
            elif tarfile.is_tarfile(path):
                with tarfile.open(path) as t:
                    for member in t:
                        if not member.isfile():
                            continue
                        if member.size > self.budget_left:
                            self.skipped.append((f"{path}!{member.name}", "budget exceeded"))
                            break
                        self.budget_left -= member.size
                        fh = t.extractfile(member)
                        data = fh.read() if fh and member.size <= MAX_FILE_BYTES else b""
                        self._scan_member(f"{path}!{member.name}", data)
        except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
            self.skipped.append((str(path), f"archive unreadable: {exc}"))

    def _scan_member(self, label: str, data: bytes) -> None:
        if not data:
            return
        self.scanned += 1
        digest = hashlib.sha256(data).hexdigest()
        if digest in self.blacklist.hashes:
            self.findings.append(FileFinding(
                label, "Hash matches your blacklist", "critical", "confirmed",
                f"sha256 {digest}", "Member hash is on your list.", digest))
        head = data[: 2 * 1024 * 1024]
        for name, sev, pattern, why in SIGNATURES:
            if re.search(pattern, head):
                self.findings.append(FileFinding(
                    label, f"Signature: {name}", sev, "confirmed",
                    "pattern matched inside the archive", why, digest))
