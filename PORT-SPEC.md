# LanGuard — PORT SPEC v1

A firewall and threat-detection console for a single LAN: a home network, a shared flat, a
friends' room, a neighbours' block. Inventory every device that has ever been seen, judge how
risky each one looks, and — with the owner's consent — pause a device's internet access.

**Authorisation boundary.** LanGuard operates on the LAN the machine is attached to. It does
not scan the public internet, does not touch a network the user is not connected to, and has
no default scan target. Every active operation names the network it applies to explicitly.

---

## 1. Scope

### In scope

1. **Device inventory** — every device on the LAN, present *and* previously seen. Active /
   idle / gone, with first-seen and last-seen times.
2. **Threat assessment** — open ports, service banners, TLS problems, suspicious DNS, ARP
   anomalies, vendor/manufacturer identity, and a local file/hash scanner.
3. **Pause Internet** — block one device from reaching the internet, reversibly, with an audit
   trail. This is the "knock it off the network" feature; see §5 for exactly what it does and
   does not do.
4. **Audit log** — every scan, every quarantine, every block, append-only, human-readable.

### Out of scope (deliberate)

- Public-internet scanning, port-scanning third-party hosts.
- Exploitation, payload delivery, shell access, credential capture.
- Evicting a device from the LAN proper (802.11 deauth). Considered and rejected: see §5.1.
- Cloud lookups. The tool must work with the network unplugged.

---

## 2. Languages

Python first, then ports (Ruby, C++, Rust) following the same behaviour contract. The spec is
written so each port can be verified against the same acceptance tests (§9).

- GUI: PyQt5 (present on this machine).
- CLI: same engine, `--json` for scripting.
- Raw sockets: scapy if present, plain `socket` otherwise. Elevation optional — see §6.

---

## 3. Discovery

A device is "on the network" if it holds an IPv4 address on the LAN *or* appears in the ARP
table *or* answers a probe. Discovery must never invent entries.

### 3a. Sources, in order of trust

1. **Interface enumeration** — choose the live LAN interface by matching the default route.
   Virtual adapters (Hyper-V, WSL, VirtualBox host-only, Tailscale, VPN) are *excluded* by
   default, with an explicit override. On the reference machine the real LAN is the Wi-Fi
   adapter at 192.168.12.243; every other adapter is virtual and must not be scanned.
2. **ARP table** (`arp -a` on Windows, `/proc/net/arp` on Linux) — devices that have spoken
   recently, including ones that do not answer ping.
3. **Neighbour cache of the gateway** — routers usually know about current leases.
4. **Active sweep** — ICMP echo then a TCP SYN/connect to a few ports for hosts that block
   ICMP. Concurrency 64, per-host timeout 400 ms, whole-/24 budget 60 s.

### 3b. Liveness classification

| State | Meaning |
|---|---|
| `active` | answered a probe within this scan |
| `idle` | seen in ARP/neighbour table within the last 15 min, no probe answer |
| `gone` | known from a previous scan, absent from every source now |

"Whether they are active or not" is therefore answered from a **persisted store**, not from
the current sweep alone. A device that has been off for a week still appears, marked `gone`,
with its last-seen timestamp.

### 3c. Store

JSON lines at `<appdata>/languard/devices.jsonl`. One record per observation; the UI collapses
to the latest per MAC. MAC-keyed, so a DHCP lease change is the same device. Records without a
MAC are keyed by IP and flagged `unstable_identity`.

---

## 4. Threat assessment

Every finding carries `severity` (info/low/medium/high/critical), `confidence` (confirmed /
likely / lead), the evidence that produced it, and a one-line explanation in plain English.
**Nothing is reported as `confirmed` unless the tool actually observed it** — an open port is
confirmed; "this device is infected" is never claimed.

### 4a. Network checks

| Check | Severity | What counts as a finding |
|---|---|---|
| risky open ports | med/high | Telnet 23, RDP 3389, SMB 445 exposed, UPnP 1900, unauthenticated ADB 5555, Redis 6379, MongoDB 27017 |
| self-signed / expired TLS | low/med | HTTPS answers with a cert that fails validation |
| DNS pointing off-LAN | med | device configured to an external resolver when the LAN has its own |
| ARP spoofing | high | two MACs claiming the gateway, or a MAC changing its IP mid-scan |
| rogue DHCP | high | a non-gateway host answering DHCP offers |
| unknown vendor | low | MAC OUI not in the bundled vendor table |
| default-credentials banner | high | service banner matches a known default-credential product **and** the port is open (reported as `likely`, never `confirmed`) |

### 4b. File / hash scanning

Only folders the user explicitly adds. Never walks outside them, never opens network shares
unless named.

- **Extension + magic-byte mismatch** — a `.jpg` whose bytes are a PE executable.
- **Signature scan** — YARA-like rule set: PowerShell `-enc` blobs, known miner strings,
  `MZ` headers in user content directories, EICAR test string for self-verification.
- **Hash blacklist** — local file the user maintains, SHA-256, one per line. No lookups.
- **Archive recursion** — zip/tar up to a depth of 3 and a 256 MB budget, then stop and say so.

Findings are `confirmed` only for an exact hash match or a signature hit; everything
heuristic is `likely` or `lead`.

---

## 5. Pause Internet

### 5.1 What was rejected, and why

Forcibly removing a device from the LAN requires either 802.11 deauthentication frames or
equivalent aggression. Both come with problems that make them wrong for this tool:

- **Deauth only works against Wi-Fi clients on your own SSID**, so it cannot touch the wired
  neighbour down the hall — the device the user most likely wants to act on.
- **It is indiscriminate.** A deauth burst is keyed on a MAC but also disrupts any client
  retrying, and on most home APs it collides with the AP's own management frames.
- **It requires spoofing the AP's identity**, which is impersonating infrastructure that is not
  the operator's, on a network that is not theirs alone.

The user chose the honest option: prevent the device from reaching the internet, and say
plainly that this is what the feature does.

### 5.2 Mechanism

"Pause Internet" makes one device unable to reach anything beyond the LAN, reversibly:

1. **ARP redirect** (requires elevation or a working raw socket): answer that device's ARP
   request for the gateway with our MAC, then either drop its traffic or forward it while
   blocking. Deleting the hijack restores normal service within one ARP cache timeout.
2. **Fallback with no elevation**: apply a local Windows Firewall rule blocking that IP's
   forwarding path, or — if the device is reached through a managed AP — disable via the AP's
   own API if configured. **If neither is possible the UI must say so**, not pretend.

### 5.3 Honest limits, shown in the GUI

- **This does not remove the device from the LAN.** It can still reach other LAN devices,
  including a printer, a NAS, or another guest.
- **It is defeated by a reboot of the target, or by a static ARP entry.** It is a deterrent on
  a home network, not an enforcement boundary.
- **A device with its own DNS/VPN can step around it.**
- **It affects only devices whose traffic passes this machine.** On a normal switched LAN most
  peer-to-peer traffic does *not*, so scope is limited to gateway-bound traffic.

The GUI shows this text in the confirm dialog before any pause is applied. There is no
"one-click kill everything" button.

### 5.4 Safety rails

- Pausing yourself, the gateway, or the DHCP server is refused, with an explanation.
- Every pause has a max lifetime (default 30 min), auto-expires, and is logged both ways.
- A global `--dry-run` prints the intended ARP behaviour without sending a packet.
- Killing the app restores every pause it created (atexit + on SIGINT).

---

## 6. Privileges

| Capability | Without elevation | With elevation |
|---|---|---|
| ARP table read | yes | yes |
| ICMP / TCP sweep | yes | yes |
| Port scan (connect scan) | yes | yes |
| SYN scan, banner grabs | partial | yes |
| ARP redirect / pause | **no** | yes |
| Firewall rule fallback | maybe | yes |

The UI states the current privilege level on the dashboard, and every capability that needs
elevation is disabled with a tooltip explaining why — never silently failing.

---

## 7. UI

Single window, four areas:

1. **Dashboard** — node count, active/idle/gone, findings by severity, privilege level, LAN
   interface and subnet in use.
2. **Devices** — sortable table: IP, MAC, vendor, hostname, state, first/last seen, risk score,
   open ports. Right-click → details, scan ports, scan files, **Pause internet**.
3. **Findings** — grouped by device and severity, each with evidence and a plain-English
   explanation.
4. **Audit** — chronological, every action with who/what/when and the outcome.

Dangerous actions are behind a confirmation that quotes §5.3.

---

## 8. CLI

```
languard devices [--json]            list inventory
languard scan [--lan 192.168.12.0/24] run discovery + checks
languard pause <ip|mac> [--minutes N]
languard resume <ip|mac> | resume --all
languard scan-files <path>           signature + hash scan of an explicit folder
languard audit [--tail N]
```

`pause` and `resume` refuse an unnamed target, and every command prints what it did in one
line on stdout, with details behind `-v`.

---

## 9. Acceptance tests (all ports must pass)

1. Interface selection picks **192.168.12.x**, not any virtual adapter, on the reference
   machine. Given only virtual adapters, it refuses and says why.
2. A device present in ARP but not answering ICMP is listed as `idle`, not omitted.
3. A device seen in an earlier scan and absent now is listed as `gone` with its last-seen time.
4. No scan target is ever inferred from the public internet; a non-private CIDR is refused.
5. `pause 127.0.0.1`, `pause <gateway>` and `pause <self>` are refused with a readable reason.
6. `--dry-run pause <ip>` sends no packet (verified by socket spy) and prints the intended
   ARP behaviour.
7. Killing the process while a pause is active restores it (verified by checking the ARP entry
   afterwards).
8. A magic-byte-mismatch fixture (`.jpg` containing `MZ`) is flagged.
9. An exact hash from the local blacklist is flagged `confirmed`; a heuristic is `likely`.
10. Archive recursion stops at depth 3 and reports that it stopped.
11. Findings never contain the word "infected" as a claim; severities and confidence appear on
    every row.
12. Audit log is append-only across restarts and records both the pause and its expiry.

---

## 10. Non-goals restated

LanGuard is not an antivirus and must not be presented as one. It does not stop a determined
attacker, does not inspect encrypted traffic, and cannot protect devices it never sees. Its
value is **visibility on a network you share with other people**, and a reversible way to
reduce one device's blast radius.
