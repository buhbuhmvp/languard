//! LanGuard core: interface selection, ARP reading, inventory.
//!
//! Behaviour must match the Python reference exactly - same three device states, same
//! virtual-adapter exclusion, same refusal rules - because every port shares one
//! devices.jsonl and one spec (../PORT-SPEC.md).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::process::Command;

pub const APP: &str = "LanGuard";
pub const VERSION: &str = "1.0.0";

pub const PROBE_PORTS: &[u16] = &[80, 443, 22, 445, 3389, 8080];

/// Ports whose mere existence is a finding.
pub const RISKY_PORTS: &[(u16, &str, &str, &str)] = &[
    (23, "Telnet", "medium", "cleartext remote login; credentials cross the LAN readable"),
    (21, "FTP", "medium", "cleartext file transfer; credentials cross the LAN readable"),
    (445, "SMB", "medium", "file sharing; the usual ransomware entry point on a home LAN"),
    (3389, "RDP", "high", "remote desktop exposed to the LAN; a brute-force target"),
    (1900, "UPnP", "medium", "devices can punch holes through the router without asking"),
    (5555, "ADB", "high", "Android debug bridge; often unauthenticated remote shell"),
    (6379, "Redis", "high", "often unauthenticated; arbitrary file write"),
    (27017, "MongoDB", "high", "historically unauthenticated by default"),
    (5900, "VNC", "high", "remote screen access, frequently with no password on home kit"),
];

/// Adapter name fragments meaning "not the physical LAN".
const VIRTUAL_MARKERS: &[&str] = &[
    "hyper-v", "vethernet", "virtualbox", "host-only", "wsl", "tailscale", "openvpn",
    "vpn", "loopback", "docker", "vmware", "virtual", "teredo", "isatap", "bluetooth",
    "wi-fi direct", "local area connection*",
];

/// MAC prefixes owned by hypervisors. The Windows adapter NAME is unreliable - VirtualBox's
/// host-only NIC enumerates as plain "Ethernet adapter Ethernet 2" - but the MAC is not.
pub fn virtual_oui(oui: &str) -> Option<&'static str> {
    match oui {
        "08:00:27" | "0a:00:27" => Some("VirtualBox host-only"),
        "00:15:5d" => Some("Hyper-V"),
        "00:50:56" | "00:0c:29" => Some("VMware"),
        "02:42" => Some("Docker"),
        "00:16:3e" => Some("Xen"),
        _ => None,
    }
}

fn vendor_oui(oui: &str) -> Option<&'static str> {
    Some(match oui {
        "00:1a:2b" | "3c:52:82" => "Intel",
        "00:13:ef" => "Realtek",
        "b8:27:eb" | "dc:a6:32" | "e4:5f:01" => "Raspberry Pi",
        "00:1b:63" | "3c:22:fb" | "f0:18:98" => "Apple",
        "44:07:0b" | "f4:f5:d8" => "Google",
        "00:1e:c0" | "8c:77:12" => "Samsung",
        "00:26:bb" | "74:c2:46" => "Amazon",
        "00:11:32" => "Synology",
        "dc:4f:22" | "84:0d:8e" => "Espressif (ESP32)",
        "00:17:88" | "ec:b5:fa" => "Philips Hue",
        _ => return None,
    })
}

pub fn utc_now() -> String {
    // No chrono dependency: format the system time by hand.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days as i64);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}+00:00")
}

/// Howard Hinnant's civil_from_days: days since epoch -> (year, month, day).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn app_dir() -> std::path::PathBuf {
    let base = std::env::var("APPDATA")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".into());
    let dir = std::path::Path::new(&base).join("LanGuard");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Normalise a MAC to aa:bb:cc:dd:ee:ff, or None for anything that is not a unicast MAC.
pub fn norm_mac(raw: &str) -> Option<String> {
    let hex: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if hex.len() != 12 {
        return None;
    }
    let mac = (0..6)
        .map(|i| &hex[i * 2..i * 2 + 2])
        .collect::<Vec<_>>()
        .join(":");
    if mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
        return None;
    }
    // multicast bit set -> not a host address
    if u8::from_str_radix(&hex[0..2], 16).ok()? & 1 != 0 {
        return None;
    }
    Some(mac)
}

pub fn is_locally_administered(mac: &str) -> bool {
    mac.split(':')
        .next()
        .and_then(|o| u8::from_str_radix(o, 16).ok())
        .map(|b| b & 0x02 != 0)
        .unwrap_or(false)
}

pub fn oui_of(mac: &str) -> String {
    // First THREE octets. Taking two silently misses every table entry.
    mac.split(':').take(3).collect::<Vec<_>>().join(":")
}

pub fn vendor_for(mac: Option<&str>) -> String {
    let Some(mac) = mac else { return String::new() };
    let oui = oui_of(mac);
    if let Some(v) = vendor_oui(&oui) {
        return v.to_string();
    }
    if is_locally_administered(mac) {
        return "randomised MAC".into();
    }
    String::new()
}

pub fn is_private_address(addr: &str) -> bool {
    let parts: Vec<u8> = addr.split('.').filter_map(|p| p.parse().ok()).collect();
    if parts.len() != 4 {
        return false;
    }
    match (parts[0], parts[1]) {
        (127, _) => false,
        (10, _) => true,
        (172, b) if (16..=31).contains(&b) => true,
        (192, 168) => true,
        _ => false,
    }
}

fn run(exe: &str, args: &[&str]) -> String {
    let mut cmd = Command::new(exe);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd.output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

#[derive(Debug, Clone)]
pub struct Interface {
    pub name: String,
    pub address: String,
    pub prefix: u8,
    pub gateway: Option<String>,
    pub is_virtual: bool,
    pub mac: Option<String>,
    pub description: String,
}

impl Interface {
    pub fn network(&self) -> String {
        format!("{}/{}", self.address, self.prefix)
    }
}

/// Read the default gateway for ONE interface only. Returning any gateway for any adapter
/// makes virtual adapters look primary and hides the real LAN behind a tie-break.
fn gateway_for(iface_name: &str, ipconfig: &str) -> Option<String> {
    let mut current = String::new();
    for line in ipconfig.lines() {
        let low = line.to_lowercase();
        if low.starts_with("ethernet adapter")
            || low.starts_with("wireless lan adapter")
            || low.starts_with("unknown adapter")
            || low.starts_with("tunnel adapter")
        {
            current = line.trim().to_string();
            continue;
        }
        if current.is_empty() || !low.contains("gateway") {
            continue;
        }
        if !current.to_lowercase().contains(&iface_name.trim().to_lowercase()) {
            continue;
        }
        if let Some(ip) = first_ipv4(line) {
            if !ip.starts_with("0.") {
                return Some(ip);
            }
        }
    }
    None
}

fn first_ipv4(line: &str) -> Option<String> {
    for tok in line.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok() && !p.is_empty()) {
            return Some(tok.to_string());
        }
    }
    None
}

/// Adapter name -> MAC, joined through the registry GUID map. `getmac` reports device paths,
/// not names, so the registry is the missing link that avoids needing elevation.
fn interface_macs() -> HashMap<String, String> {
    let mut names: HashMap<String, String> = HashMap::new();
    let reg = run(
        "reg",
        &[
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}",
            "/s",
        ],
    );
    let mut current: Option<String> = None;
    for line in reg.lines() {
        if let Some(pos) = line.find("}\\Connection") {
            if let Some(open) = line[..pos].rfind('{') {
                current = Some(line[open + 1..pos].to_lowercase());
                continue;
            }
        }
        if let Some(pos) = line.find("Name    REG_SZ") {
            if let Some(c) = current.take() {
                names.insert(c, line[pos + 12..].trim().to_string());
            }
        }
    }

    let mut result = HashMap::new();
    for line in run("getmac", &["/fo", "csv", "/nh"]).lines() {
        let mut it = line.split("\",\"");
        let mac_raw = it.next().unwrap_or("").trim_matches('"');
        let Some(mac) = norm_mac(mac_raw) else { continue };
        let rest = it.next().unwrap_or("");
        let Some(g1) = rest.find('{') else { continue };
        let Some(g2) = rest.find('}') else { continue };
        let guid = rest[g1 + 1..g2].to_lowercase();
        if let Some(name) = names.get(&guid) {
            result.insert(name.clone(), mac);
        }
    }
    result
}

pub fn list_interfaces() -> Vec<Interface> {
    let output = run("ipconfig", &[]);
    let mut found: Vec<Interface> = Vec::new();
    let mut header = String::new();
    let mut addr: Option<String> = None;
    let mut prefix: u8 = 24;

    for line in output.lines() {
        let trimmed = line.trim_end();
        let low = trimmed.to_lowercase();
        let is_header = trimmed.ends_with(':')
            && (low.starts_with("ethernet adapter")
                || low.starts_with("wireless lan adapter")
                || low.starts_with("unknown adapter")
                || low.starts_with("tunnel adapter"));
        if is_header {
            header = trimmed[..trimmed.len() - 1].to_string();
            addr = None;
            prefix = 24;
            continue;
        }
        if !trimmed.contains("IPv4") {
            continue;
        }
        if let Some(ip) = first_ipv4(&trimmed) {
            addr = Some(ip);
            if let Some(mask) = first_ipv4(&trimmed[trimmed.find(':').unwrap_or(0)..].replace(&addr.clone().unwrap_or_default(), "")) {
                if let Ok(v) = u32::from_str_radix(&mask.split('.').filter_map(|p| {
                    p.parse::<u8>().ok().map(|b| format!("{b:02x}"))
                }).collect::<String>(), 16) {
                    let bits = v.leading_ones() as u8;
                    if bits > 0 {
                        prefix = bits;
                    }
                }
            }
        }
        if let (Some(a), false) = (addr.clone(), header.is_empty()) {
            let virt = VIRTUAL_MARKERS.iter().any(|m| header.to_lowercase().contains(m));
            found.push(Interface {
                name: header.clone(),
                address: a,
                prefix,
                gateway: None,
                is_virtual: virt,
                mac: None,
                description: header.clone(),
            });
            addr = None;
        }
    }

    let macs = interface_macs();
    for i in &mut found {
        let short = i
            .name
            .to_lowercase()
            .rsplit("adapter")
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        for (name_key, mac) in &macs {
            let key = name_key.to_lowercase();
            if !short.is_empty() && (short == key || key.contains(&short) || short.contains(&key)) {
                i.mac = Some(mac.clone());
                break;
            }
        }
        if let Some(mac) = &i.mac {
            if let Some(kind) = virtual_oui(&oui_of(mac)) {
                i.is_virtual = true;
                i.description = format!("{} [{kind}]", i.description);
            }
        }
    }

    for i in &mut found {
        i.gateway = gateway_for(&i.name, &output);
    }

    // de-duplicate by address, preferring the physical entry
    let mut by_addr: BTreeMap<String, Interface> = BTreeMap::new();
    for i in found {
        match by_addr.get(&i.address) {
            Some(prev) if !(prev.is_virtual && !i.is_virtual) => {}
            _ => {
                by_addr.insert(i.address.clone(), i);
            }
        }
    }
    by_addr.into_values().collect()
}

pub fn pick_lan(include_virtual: bool) -> Result<Interface, String> {
    let all = list_interfaces();
    let mut candidates: Vec<Interface> = all
        .iter()
        .filter(|i| !i.address.starts_with("127."))
        .filter(|i| include_virtual || !i.is_virtual)
        .cloned()
        .collect();

    if candidates.is_empty() {
        let listed = if all.is_empty() {
            "none".to_string()
        } else {
            all.iter()
                .map(|i| format!("{} ({})", i.name, i.address))
                .collect::<Vec<_>>()
                .join(", ")
        };
        return Err(format!(
            "No physical LAN interface found. Only virtual adapters are present ({listed}). \
             Connect to the network you want to inspect, or pass --include-virtual."
        ));
    }

    candidates.sort_by_key(|i| {
        (
            std::cmp::Reverse(i.gateway.is_some()),
            std::cmp::Reverse(is_private_address(&i.address)),
        )
    });
    let chosen = candidates.into_iter().next().unwrap();
    if !is_private_address(&chosen.address) {
        return Err(format!(
            "The only usable interface ({}, {}) is not on a private network. LanGuard only \
             inspects private LAN ranges.",
            chosen.name,
            chosen.network()
        ));
    }
    Ok(chosen)
}

#[derive(Debug, Clone)]
pub struct ArpEntry {
    pub ip: String,
    pub mac: String,
    pub source: String,
}

pub fn read_arp_table() -> Vec<ArpEntry> {
    let mut entries = Vec::new();
    for line in run("arp", &["-a"]).lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 3 {
            continue;
        }
        let (ip, mac_raw) = (toks[0], toks[1]);
        if !is_private_address(ip) && !ip.starts_with("169.254.") {
            continue;
        }
        let Some(mac) = norm_mac(mac_raw) else { continue };
        let kind = toks[2].to_lowercase();
        entries.push(ArpEntry {
            ip: ip.to_string(),
            mac,
            source: if kind == "static" { "arp-static".into() } else { "arp".into() },
        });
    }
    entries
}
