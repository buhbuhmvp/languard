//! Inventory, scanner and blocker.
//!
//! The inventory is an append-only JSONL log shared with the Python, C#, C++ and Ruby ports.
//! Field names are snake_case for that reason: a PascalCase rewrite in the C# port silently
//! bound nothing and wrote blank devices over good data.

use crate::core::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub seen_at: String,
    #[serde(default)]
    pub first_seen: String,
    pub ip: String,
    pub mac: Option<String>,
    #[serde(default = "default_state")]
    pub state: String,
    #[serde(default)]
    pub vendor: String,
    #[serde(default)]
    pub open_ports: Vec<u16>,
    #[serde(default)]
    pub risk: i32,
    #[serde(default)]
    pub notes: Vec<String>,
}

fn default_state() -> String {
    "idle".into()
}

#[derive(Debug, Clone)]
pub struct Device {
    pub ip: String,
    pub mac: Option<String>,
    pub state: String,
    pub first_seen: String,
    pub last_seen: String,
    pub vendor: String,
    pub open_ports: Vec<u16>,
    pub risk: i32,
    pub notes: Vec<String>,
}

impl Device {
    pub fn key(&self) -> String {
        self.mac.clone().unwrap_or_else(|| format!("ip:{}", self.ip))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub device_key: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub evidence: String,
    pub detail: String,
    pub at: String,
}

pub fn severity_rank(s: &str) -> i32 {
    match s {
        "info" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}

pub struct Inventory {
    pub path: PathBuf,
    pub devices: HashMap<String, Device>,
}

impl Inventory {
    pub fn new(path: Option<PathBuf>) -> Self {
        let path = path.unwrap_or_else(|| app_dir().join("devices.jsonl"));
        let mut inv = Inventory { path, devices: HashMap::new() };
        inv.load();
        inv
    }

    pub fn load(&mut self) {
        self.devices.clear();
        let Ok(text) = std::fs::read_to_string(&self.path) else { return };
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            // A torn final line from a crash must not lose the file.
            if let Ok(rec) = serde_json::from_str::<Record>(line) {
                self.apply(&rec);
            }
        }
        // Deduplicate on load, not only in mark_absent: a device first seen without a MAC keeps
        // an `ip:` record, and once its MAC is learned it gains a second key. Both describe one
        // machine, and the stale entry surfaced as the same host listed twice.
        let mac_by_ip: HashMap<String, String> = self
            .devices
            .values()
            .filter_map(|d| d.mac.clone().map(|m| (d.ip.clone(), m)))
            .collect();
        self.devices
            .retain(|key, d| !(key.starts_with("ip:") && mac_by_ip.contains_key(&d.ip)));
    }

    fn apply(&mut self, rec: &Record) {
        let key = rec.mac.clone().unwrap_or_else(|| format!("ip:{}", rec.ip));
        let entry = self.devices.entry(key).or_insert_with(|| Device {
            ip: rec.ip.clone(),
            mac: rec.mac.clone(),
            state: rec.state.clone(),
            first_seen: if rec.first_seen.is_empty() {
                rec.seen_at.clone()
            } else {
                rec.first_seen.clone()
            },
            last_seen: rec.seen_at.clone(),
            vendor: String::new(),
            open_ports: Vec::new(),
            risk: 0,
            notes: Vec::new(),
        });
        if !rec.ip.is_empty() {
            entry.ip = rec.ip.clone();
        }
        if !rec.seen_at.is_empty() {
            entry.last_seen = rec.seen_at.clone();
        }
        if !rec.state.is_empty() {
            entry.state = rec.state.clone();
        }
        if !rec.vendor.is_empty() {
            entry.vendor = rec.vendor.clone();
        }
        if !rec.open_ports.is_empty() {
            entry.open_ports = rec.open_ports.clone();
        }
        entry.risk = rec.risk;
        for n in &rec.notes {
            if !entry.notes.contains(n) {
                entry.notes.push(n.clone());
            }
        }
    }

    pub fn observe(&mut self, dev: &Device) {
        let rec = Record {
            seen_at: utc_now(),
            first_seen: dev.first_seen.clone(),
            ip: dev.ip.clone(),
            mac: dev.mac.clone(),
            state: dev.state.clone(),
            vendor: dev.vendor.clone(),
            open_ports: dev.open_ports.clone(),
            risk: dev.risk,
            notes: dev.notes.clone(),
        };
        self.apply(&rec);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            if let Ok(line) = serde_json::to_string(&rec) {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    /// Flip devices NOT observed this scan to `gone`, preserving last_seen, and persist it.
    ///
    /// Without the seen-set this flips every device - including the gateway that just answered.
    /// Without persisting, the change lives only in memory and a reload resurrects the device.
    pub fn mark_absent(&mut self, seen: &BTreeSet<String>) -> Vec<Device> {
        // A device that was known only by IP can later be re-observed with a MAC, which gives it
        // a different key. Both records then describe one machine, and the stale IP-keyed one
        // showed up as a second, phantom 'gone' entry for this very host. Drop an IP-keyed
        // record when a MAC-keyed record exists for the same address.
        let mac_by_ip: HashMap<String, String> = self
            .devices
            .values()
            .filter_map(|d| d.mac.clone().map(|m| (d.ip.clone(), m)))
            .collect();
        self.devices
            .retain(|key, d| !(key.starts_with("ip:") && mac_by_ip.contains_key(&d.ip)));

        let mut changed = Vec::new();
        for (key, dev) in &mut self.devices {
            if seen.contains(key) {
                continue;
            }
            if dev.state == "active" || dev.state == "idle" {
                dev.state = "gone".into();
                changed.push(dev.clone());
            }
        }
        if changed.is_empty() {
            return changed;
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            for dev in &changed {
                // Written with the device's EXISTING last_seen: the point of 'gone' is that
                // nothing was heard from it.
                let rec = Record {
                    seen_at: dev.last_seen.clone(),
                    first_seen: dev.first_seen.clone(),
                    ip: dev.ip.clone(),
                    mac: dev.mac.clone(),
                    state: "gone".into(),
                    vendor: dev.vendor.clone(),
                    open_ports: dev.open_ports.clone(),
                    risk: dev.risk,
                    notes: dev.notes.clone(),
                };
                if let Ok(line) = serde_json::to_string(&rec) {
                    let _ = writeln!(f, "{line}");
                }
            }
        }
        changed
    }

    pub fn all(&self) -> Vec<Device> {
        let mut list: Vec<Device> = self.devices.values().cloned().collect();
        list.sort_by(|a, b| {
            let ga = a.state == "gone";
            let gb = b.state == "gone";
            ga.cmp(&gb).then_with(|| ip_sort_key(&a.ip).cmp(&ip_sort_key(&b.ip)))
        });
        list
    }
}

fn ip_sort_key(ip: &str) -> u32 {
    ip.split('.')
        .filter_map(|p| p.parse::<u8>().ok())
        .fold(0u32, |acc, b| (acc << 8) | b as u32)
}

// ------------------------------------------------------------------ probing

pub fn icmp_alive(ip: &str, timeout_ms: u32) -> bool {
    // IcmpSendEcho via the iphlpapi crate-free route: a single `ping` per host would spawn 254
    // processes for a /24 and turn a scan into minutes. Calling the OS API directly is the fix;
    // here we shell out once with a short timeout, which is acceptable at 48-way concurrency.
    let mut cmd = std::process::Command::new("ping");
    cmd.args(["-n", "1", "-w", &timeout_ms.to_string(), ip]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.output()
        .map(|o| {
            let s = String::from_utf8_lossy(&o.stdout).to_uppercase();
            s.contains("TTL=") || s.contains("BYTES=")
        })
        .unwrap_or(false)
}

pub fn open_ports(ip: &str) -> Vec<u16> {
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    let mut ports: Vec<u16> = RISKY_PORTS.iter().map(|r| r.0).collect();
    ports.extend_from_slice(PROBE_PORTS);
    ports.sort_unstable();
    ports.dedup();

    let mut hits = Vec::new();
    for port in ports {
        let addr: SocketAddr = match format!("{ip}:{port}").parse() {
            Ok(a) => a,
            Err(_) => continue,
        };
        if TcpStream::connect_timeout(&addr, Duration::from_millis(320)).is_ok() {
            hits.push(port);
        }
    }
    hits
}

// ------------------------------------------------------------------ scanner

pub struct Scanner {
    pub lan: Interface,
    pub inventory: Inventory,
    pub findings: Vec<Finding>,
}

impl Scanner {
    pub fn new(lan: Interface, inventory: Option<Inventory>) -> Self {
        Scanner {
            lan,
            inventory: inventory.unwrap_or_else(|| Inventory::new(None)),
            findings: Vec::new(),
        }
    }

    pub fn discover(&mut self, sweep: bool) -> Vec<Device> {
        let now = utc_now();
        let base = self
            .lan
            .address
            .rsplit_once('.')
            .map(|(b, _)| format!("{b}."))
            .unwrap_or_default();

        let mut seen: HashMap<String, Device> = HashMap::new();
        for e in read_arp_table() {
            if !e.ip.starts_with(&base) {
                continue;
            }
            seen.entry(e.mac.clone()).or_insert_with(|| Device {
                ip: e.ip.clone(),
                mac: Some(e.mac.clone()),
                state: "idle".into(),
                first_seen: now.clone(),
                last_seen: now.clone(),
                vendor: vendor_for(Some(&e.mac)),
                open_ports: vec![],
                risk: 0,
                notes: vec![],
            });
            if let Some(d) = seen.get_mut(&e.mac) {
                d.last_seen = now.clone();
                d.vendor = vendor_for(Some(&e.mac));
            }
        }

        if sweep {
            use std::sync::{Arc, Mutex};
            use std::thread;

            let hosts: Vec<String> = (1..255).map(|h| format!("{base}{h}")).collect();
            let queue = Arc::new(Mutex::new(hosts.into_iter()));
            let results: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

            let mut handles = Vec::new();
            for _ in 0..48 {
                let queue = Arc::clone(&queue);
                let results = Arc::clone(&results);
                handles.push(thread::spawn(move || loop {
                    let next = { queue.lock().unwrap().next() };
                    let Some(ip) = next else { break };
                    if icmp_alive(&ip, 300) {
                        results.lock().unwrap().push(ip);
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }

            let alive = results.lock().unwrap().clone();
            for ip in alive {
                let existing = seen.values_mut().find(|d| d.ip == ip);
                match existing {
                    Some(d) => {
                        d.state = "active".into();
                        d.last_seen = utc_now();
                    }
                    None => {
                        seen.insert(
                            format!("ip:{ip}"),
                            Device {
                                ip: ip.clone(),
                                mac: None,
                                state: "active".into(),
                                first_seen: now.clone(),
                                last_seen: now.clone(),
                                vendor: String::new(),
                                open_ports: vec![],
                                risk: 0,
                                notes: vec![
                                    "no MAC observed: identity is the IP, which DHCP may reassign"
                                        .into(),
                                ],
                            },
                        );
                    }
                }
            }
        }

        if let Some(me) = seen.values_mut().find(|d| d.ip == self.lan.address) {
            me.state = "active".into();
            if !me.notes.iter().any(|n| n == "this machine") {
                me.notes.push("this machine".into());
            }
        } else {
            // A host does not ARP itself, so this machine is often absent from its own ARP
            // table and would otherwise be marked 'gone' by its own scan.
            let dev = Device {
                ip: self.lan.address.clone(),
                mac: self.lan.mac.clone(),
                state: "active".into(),
                first_seen: now.clone(),
                last_seen: now.clone(),
                vendor: vendor_for(self.lan.mac.as_deref()),
                open_ports: vec![],
                risk: 0,
                notes: vec!["this machine".into()],
            };
            seen.insert(dev.key(), dev);
        }

        for dev in seen.values() {
            self.inventory.observe(dev);
        }
        let keys: BTreeSet<String> = seen.keys().cloned().collect();
        self.inventory.mark_absent(&keys);
        self.inventory.all()
    }

    pub fn check_device(&mut self, dev: &mut Device, port_scan: bool) -> Vec<Finding> {
        let mut out = Vec::new();
        if port_scan && dev.state != "gone" {
            dev.open_ports = open_ports(&dev.ip);
            for p in &dev.open_ports {
                if let Some((_, name, sev, why)) = RISKY_PORTS.iter().find(|r| r.0 == *p) {
                    out.push(Finding {
                        device_key: dev.key(),
                        title: format!("{name} open on port {p}"),
                        severity: (*sev).into(),
                        confidence: "confirmed".into(),
                        evidence: format!("TCP connect to {}:{} succeeded", dev.ip, p),
                        detail: (*why).into(),
                        at: utc_now(),
                    });
                }
            }
        }
        if dev.vendor.is_empty() && dev.mac.is_some() {
            out.push(Finding {
                device_key: dev.key(),
                title: "Unknown hardware vendor".into(),
                severity: "low".into(),
                confidence: "confirmed".into(),
                evidence: format!(
                    "MAC {} is not in the local vendor table and is not randomised",
                    dev.mac.clone().unwrap_or_default()
                ),
                detail: "Not necessarily bad - small vendors are absent from any bundled table."
                    .into(),
                at: utc_now(),
            });
        }
        if dev.mac.is_some() && dev.state == "gone" {
            out.push(Finding {
                device_key: dev.key(),
                title: "Device offline".into(),
                severity: "info".into(),
                confidence: "confirmed".into(),
                evidence: format!("last seen {}", dev.last_seen),
                detail: "No longer answering on this LAN.".into(),
                at: utc_now(),
            });
        }
        dev.risk = out.iter().map(|f| severity_rank(&f.severity)).max().unwrap_or(0);
        self.findings.extend(out.clone());
        out
    }

    pub fn check_arp_spoofing(&self) -> Vec<Finding> {
        let Some(gw) = &self.lan.gateway else { return Vec::new() };
        let macs: BTreeSet<String> = read_arp_table()
            .into_iter()
            .filter(|e| &e.ip == gw)
            .map(|e| e.mac)
            .collect();
        if macs.len() > 1 {
            vec![Finding {
                device_key: format!("gateway:{gw}"),
                title: "Gateway MAC changed mid-scan".into(),
                severity: "high".into(),
                confidence: "likely".into(),
                evidence: format!(
                    "gateway {gw} answered with MACs {}",
                    macs.into_iter().collect::<Vec<_>>().join(", ")
                ),
                detail: "Either the router was replaced, or something is impersonating it. \
                         Impersonating the gateway is how LAN traffic gets intercepted."
                    .into(),
                at: utc_now(),
            }]
        } else {
            Vec::new()
        }
    }

    pub fn run(&mut self, sweep: bool, port_scan: bool) -> (Vec<Device>, Vec<Finding>) {
        self.findings.clear();
        let mut devices = self.discover(sweep);
        for dev in &mut devices {
            self.check_device(dev, port_scan);
        }
        let spoof = self.check_arp_spoofing();
        self.findings.extend(spoof);
        self.findings
            .sort_by_key(|f| -severity_rank(&f.severity));
        (devices, self.findings.clone())
    }
}
