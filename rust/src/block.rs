//! Firewall enforcement for LanGuard (Rust port).
//!
//! BLOCK is enforced and survives reboot: a Windows Firewall rule stopping traffic between this
//! machine and one device. CLOSE PORT is a BLOCK scoped to one port - it cannot close a socket
//! on another machine, it makes that port unreachable from here.

use crate::core::{is_private_address, utc_now};
use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockRule {
    #[serde(default)]
    pub target_ip: String,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default = "both")]
    pub direction: String,
    #[serde(default)]
    pub created: String,
    #[serde(default)]
    pub reason: String,
}

fn both() -> String {
    "both".into()
}

impl BlockRule {
    pub fn rule_name(&self) -> String {
        let ports = if self.ports.is_empty() {
            "all".to_string()
        } else {
            let mut sorted = self.ports.clone();
            sorted.sort_unstable();
            sorted
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join("-")
        };
        format!(
            "LanGuard-{}-{}-{}",
            self.target_ip.replace('.', "_"),
            ports,
            self.direction
        )
    }
}

pub fn is_elevated() -> bool {
    // `net session` requires admin; its exit status is the cheapest available probe.
    let mut cmd = Command::new("net");
    cmd.arg("session");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn netsh(args: &[String]) -> String {
    let mut cmd = Command::new("netsh");
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.output()
        .map(|o| {
            let mut s = String::from_utf8_lossy(&o.stdout).to_string();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            s
        })
        .unwrap_or_default()
}

pub fn validate(target_ip: &str, ports: &[u16]) {
    let parts: Vec<&str> = target_ip.split('.').collect();
    if parts.len() != 4 || parts.iter().any(|p| p.parse::<u8>().is_err()) {
        panic!("{target_ip:?} is not an IP address");
    }
    if target_ip.starts_with("127.") {
        panic!("Refusing to block loopback: it is this machine's own stack.");
    }
    if !is_private_address(target_ip) {
        panic!(
            "{target_ip} is not a private address. LanGuard only blocks devices on the LAN it \
             is attached to."
        );
    }
    for p in ports {
        if *p < 1 {
            panic!("port {p} out of range");
        }
    }
}

/// Create the block. Returns Err with a user-facing message when it cannot be enforced.
pub fn block(
    target_ip: &str,
    ports: Vec<u16>,
    direction: &str,
    reason: &str,
) -> Result<BlockRule, String> {
    validate(target_ip, &ports);

    if !is_elevated() {
        return Err(
            "Firewall blocks need Administrator. Run LanGuard elevated, or use 'pause' \
             (ARP redirect) which needs Npcap but not the firewall."
                .into(),
        );
    }

    let mut ports = ports;
    ports.sort_unstable();
    ports.dedup();

    let rule = BlockRule {
        target_ip: target_ip.to_string(),
        ports: ports.clone(),
        direction: direction.to_string(),
        created: utc_now(),
        reason: reason.to_string(),
    };

    let dirs: Vec<&str> = if direction == "both" {
        vec!["in", "out"]
    } else {
        vec![direction]
    };

    for d in dirs {
        let name = format!("{}-{d}", rule.rule_name());
        // Deleting a non-existent rule returns non-zero; that is fine and must not be an error.
        netsh(&[
            "advfirewall".into(),
            "firewall".into(),
            "delete".into(),
            "rule".into(),
            format!("name={name}"),
        ]);

        let mut args: Vec<String> = vec![
            "advfirewall".into(),
            "firewall".into(),
            "add".into(),
            "rule".into(),
            format!("name={name}"),
            format!("dir={d}"),
            "action=block".into(),
            format!("remoteip={target_ip}"),
        ];
        if !ports.is_empty() {
            args.push("protocol=TCP".into());
            args.push(format!(
                "localport={}",
                ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",")
            ));
        }
        let out = netsh(&args);
        if !out.contains("Ok") {
            return Err(format!("netsh refused the rule: {}", out.trim()));
        }
    }
    Ok(rule)
}

pub fn close_port(target_ip: &str, port: u16, reason: &str) -> Result<BlockRule, String> {
    block(target_ip, vec![port], "both", reason)
}

pub fn unblock(target_ip: &str) -> u32 {
    // The state file is advisory; the firewall may hold rules from an earlier run, so delete
    // both directions for every port variant we could have created.
    let mut removed = 0;
    let shapes = ["all", "3389", "23", "21", "445", "1900", "5555", "6379", "27017", "5900"];
    for shape in shapes {
        for d in ["in", "out"] {
            let name = format!("LanGuard-{}-{shape}-both-{d}", target_ip.replace('.', "_"));
            let out = netsh(&[
                "advfirewall".into(),
                "firewall".into(),
                "delete".into(),
                "rule".into(),
                format!("name={name}"),
            ]);
            if !out.trim().is_empty() && !out.contains("No rules match") {
                removed += 1;
            }
        }
    }
    removed
}

/// Ask Windows whether the rule exists, rather than trusting our own state.
pub fn verify(rule: &BlockRule) -> bool {
    let name = format!("{}-in", rule.rule_name());
    let out = netsh(&[
        "advfirewall".into(),
        "firewall".into(),
        "show".into(),
        "rule".into(),
        format!("name={name}"),
    ]);
    out.contains(&rule.target_ip)
}
