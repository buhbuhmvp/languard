# LanGuard 1.0.0

A LAN firewall and threat-detection tool for **one network** — a home network, a shared flat, a
friends' room, a neighbours' block. It inventories every device including ones currently
offline, assesses how risky each looks, and lets you cut a device's traffic off.

Five implementations share one spec and one on-disk inventory.

| Port | CLI | GUI | Status |
|---|---|---|---|
| **Python** (reference) | `python -m languard` | PyQt5 desktop | ✅ both verified |
| **C#** (.NET 10) | `languard` | `languard-gui` (WinForms) | CLI + GUI ✅ verified |
| **C++** (MinGW + Qt 6) | `languard.exe` | `languard-gui.exe` (Qt Widgets) | CLI + GUI ✅ verified |
| **Rust** (egui 0.37) | `languard` | `languard-gui` | ✅ both verified |
| **Rails 8.1** | `bin/rails server` | web UI | ✅ verified |
| **React dashboard** | — | Vite + React 18 | ✅ verified |
| **Flask API** | `python -m languard.server` | — | ✅ verified |

---

## The two enforcement features

Both are **firewall** operations, and both are honest about their reach.

**Block all traffic** — stops traffic between *this machine* and one device, on every port.
Survives reboot. Needs Administrator.

**Close port** — the same, scoped to one port. **It cannot close a socket on another machine:**
that socket belongs to that machine's OS. What it does is make the port unreachable from here,
which is the part one host can actually enforce.

Neither removes a device from the LAN. It can still reach your printer, your NAS, and every
other guest. A device using its own DNS or VPN may step around an ARP-level block.

Deliberately **not built**: 802.11 deauthentication. It only reaches Wi-Fi clients on your own
SSID, is indiscriminate, and works by impersonating an access point that is not yours.

---

## What "active or not" means

The inventory is an **append-only observation log**, collapsed to the latest record per MAC.
Three states:

- `active` — answered a probe in this scan
- `idle` — present in the ARP table but silent to probes
- `gone` — known from an earlier scan, absent from every source now

A device switched off a week ago still appears with its last-seen time. That is the difference
between an inventory and a ping sweep.

---

## Running it

```bash
# Python (reference implementation)
python -m languard devices
python -m languard scan
python -m languard block 192.168.12.50 --ports 3389
python -m languard close-port 192.168.12.50 3389
python -m languard unblock 192.168.12.50
python -m languard scan-files ~/Downloads
python -m languard.gui                         # PyQt5 desktop

# Flask API (separate deliverable)
python -m languard.server --port 8551          # prints a token; POST calls need it

# React dashboard
cd dashboard && npm install && npm run dev     # http://127.0.0.1:8552

# Rails
cd rails && bin/rails server -p 8553

# Rust
cd rust && cargo build --release
./target/release/languard devices
./target/release/languard-gui.exe
```

---

## Data files (`%APPDATA%\LanGuard\`)

| File | Purpose |
|---|---|
| `devices.jsonl` | append-only observations; **shared by all five ports** |
| `audit.jsonl` | every pause, resume, block and expiry |
| `blacklist.txt` | SHA-256 hashes you maintain; one per line, `#` comments |

Every port reads and writes the same `devices.jsonl`, and `tests/parity.py` proves it: after a
single scan, all five must report the same device count and the same state split.

Field names are **snake_case** (`seen_at`, `first_seen`, `open_ports`). That is load-bearing: a
port that binds PascalCase silently reads nothing and then writes blank records over a good
inventory.

---

## Tests

```bash
python tests/test_acceptance.py   # 33 checks: interface selection, states, safety rails
python tests/test_filescan.py     # 10 checks: signatures, blacklist, disguised executables
python tests/parity.py            # all five ports must agree on the inventory
```

All run offline. Only the firewall actions need elevation, and they refuse cleanly without it.

---

## Safety rails

- Blocking **this machine**, **the gateway**, **loopback**, or **any address off this LAN** is
  refused with a written reason.
- `--dry-run` prints what would happen and sends nothing.
- Every rule is named `LanGuard-<ip>-<ports>-<direction>` so it is auditable and removable.
- Ports outside 1–65535, and non-IP targets, are rejected before anything is executed.

---

## Bugs this codebase carries scars from

Each was found by testing, not by review:

- **`mark_absent` without a seen-set** flipped *every* device to `gone`, including the gateway
  that had just answered.
- **State changes that weren't persisted** lived only in memory, so a reload resurrected offline
  devices as `idle` forever.
- **PascalCase JSON in the C# port** silently bound nothing and wrote blank records over a good
  inventory.
- **A host doesn't ARP itself**, so this machine was marked `gone` by its own scan until it was
  added explicitly with its MAC.
- **An `ip:` record and a MAC record for one device** both survived, showing a single machine
  twice. Deduplication must happen on **load**, not only on write.
- **`IcmpCreateFile` needs `icmpapi.h`**, and shelling out to `ping` per address turned a /24
  sweep into a 200-second hang.
- **A `return` where a `continue` belonged** killed each sweep worker after the first silent host.
- **Vite binds `[::1]`** when it says "localhost", so `127.0.0.1` refuses while its own log
  reports ready.
- **The EICAR test string cannot be a fixture** on a machine with real-time protection: Defender
  deletes it within half a second, and the scan then reads a file that no longer exists.

---

## Known limits

- **Not an antivirus.** No kernel driver, no behavioural detection. It never claims a machine is
  infected.
- **Signature scanning is shallow** — seven byte patterns plus your own hashes.
- **No TLS inspection.** Encrypted traffic is opaque.
- **A silent device cannot be assessed.** Not in ARP and not answering means `gone`, not `safe`.
- **One LAN at a time**, chosen by the interface carrying the default route. With only virtual
  adapters present it refuses rather than guessing.
- **Firewall enforcement is unverified end-to-end.** This machine never ran it elevated. The
  refusal path, argument validation and `needs_elevation` responses are all tested; actual
  `netsh` rule creation is not.
- **C# and C++ have no GUI yet.** Their engines are complete and pass the parity test.
