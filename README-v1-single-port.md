# LanGuard 1.0.0

A firewall and threat-detection console for **one LAN** — a home network, a shared flat, a
friends' room, a neighbours' block. It shows every device on the network including ones that
are currently offline, judges how risky each one looks, and lets you pause a device's internet
access.

Python 3.10+, PyQt5. No cloud calls, no accounts, no telemetry. Works with the network
unplugged.

---

## What it actually does

**Device inventory.** Every device that has ever been seen, persisted to disk. Each row is
`active` (answered a probe just now), `idle` (in the ARP table but silent to probes), or `gone`
(known from an earlier scan, absent now). A device that has been switched off for a week still
appears, with the time it was last seen — that is the difference between an inventory and a
ping sweep.

**Threat assessment.** Open ports with the risky ones called out, unknown and randomised MAC
handling, gateway-MAC-change detection (the classic ARP spoof), and an optional signature +
hash scan of folders you point it at. Every finding carries a severity, a confidence
(`confirmed` / `likely` / `lead`), and the evidence that produced it.

**Pause Internet.** Blocks one device's access to the internet, reversibly, with an audit
trail. Read the next section before using it.

---

## What Pause Internet does *not* do

This is the important part. "Knock a device off the network" is not a thing one machine can do
to another on a switched LAN without attacking it. What LanGuard does instead:

- It answers that device's ARP request for the gateway with **this machine's** MAC, so the
  device's internet-bound traffic arrives here and is dropped.
- It **does not remove the device from the LAN.** It can still reach your printer, your NAS,
  and every other guest.
- A **reboot of that device clears it**, and a static ARP entry defeats it entirely.
- A device with its own DNS or a VPN can step around it.
- It only affects traffic that would have gone through this machine's gateway.

Treat it as a **deterrent on a network you share**, not an enforcement boundary. The GUI says
all of this in the confirmation dialog, because a tool that overstates its reach is worse than
no tool.

Deliberately **not implemented**: 802.11 deauthentication. It only works against Wi-Fi clients
on your own SSID (so it cannot touch the wired neighbour), it disrupts other clients retrying
in the same window, and it works by impersonating the access point — infrastructure that isn't
yours, on a network that isn't only yours.

---

## Install and run

```bash
pip install PyQt5          # the only non-stdlib dependency for the GUI

python -m languard devices              # inventory
python -m languard scan                 # discover + assess
python -m languard scan-files ~/Downloads
python -m languard pause 192.168.12.50 --minutes 30
python -m languard resume --all
python -m languard audit --tail 20
python -m languard.gui                  # desktop console
```

Scanning, the inventory and the file scanner need **no elevation**. Pausing needs
**Administrator + Npcap**, because it forges ARP replies. Without both, the Pause button is
disabled with an explanation rather than silently failing.

---

## Safety rails

- Pausing **this machine**, **the gateway**, **loopback**, or **any address off this LAN** is
  refused, with a written reason.
- Every pause has a maximum lifetime (default 30 min) and auto-expires.
- Killing the app restores every pause it created (`atexit` plus SIGINT/SIGTERM handlers).
  A pause that outlived its process would leave a device broken with no visible cause.
- `--dry-run` prints the intended ARP behaviour and sends no packet.
- All actions append to `%APPDATA%\LanGuard\audit.jsonl`.

---

## Data files (`%APPDATA%\LanGuard\`)

| File | Purpose |
|---|---|
| `devices.jsonl` | append-only observation log; the inventory is the latest record per MAC |
| `audit.jsonl` | every pause, resume and expiry |
| `blacklist.txt` | SHA-256 hashes you add yourself; one per line, `#` comments |

The inventory is append-only on purpose: overwriting a row loses the history that makes
"offline since Tuesday" answerable.

---

## Tests

```bash
python tests/test_acceptance.py   # interface selection, states, safety rails   (33 checks)
python tests/test_filescan.py     # signatures, blacklist, disguised executables (10 checks)
```

Both run offline and need no elevation.

**Note on EICAR**: the standard AV test string cannot be used as a fixture here. Real-time
protection deletes it within half a second of creation (verified), so the scanner would be
tested against a file that no longer exists. The test uses an encoded-PowerShell signature
instead, which exercises the same code path.

---

## Known limits

- **Not an antivirus.** No kernel driver, no boot-time scanning, no behavioural detection.
  It cannot claim a machine is infected and never does.
- **Signature scanning is shallow.** Seven byte patterns plus your own hashes. It catches the
  obvious and the known, not the novel.
- **Encrypted traffic is opaque.** No TLS inspection.
- **A device that never speaks cannot be assessed.** If it is not in ARP and does not answer,
  the tool reports `gone`, not `safe`.
- **One LAN at a time.** It inspects the interface carrying the default route and refuses when
  no physical LAN can be identified (rather than scanning a Hyper-V or VPN adapter).
