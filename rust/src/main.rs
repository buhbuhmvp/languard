use languard::{block, core, scanner};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!("{} {} - firewall and threat detection for one LAN\n", core::APP, core::VERSION);
        println!("Blocking stops traffic between this machine and one device. It does NOT");
        println!("remove that device from the LAN, and it cannot close a port listening on");
        println!("someone else's machine - it makes that port unreachable from here.\n");
        println!("commands:\n  devices\n  scan [--no-ports] [--no-sweep]\n  block <ip> [--ports 1,2]\n  close-port <ip> <port>\n  unblock <ip>\n  rules\n  version");
        return;
    }

    match args[0].as_str() {
        "version" => println!("{} {}", core::APP, core::VERSION),
        "devices" => {
            let inv = scanner::Inventory::new(None);
            let list = inv.all();
            if list.is_empty() {
                println!("  no devices known yet. Run: languard scan");
                return;
            }
            print_devices(&list);
        }
        "scan" => {
            let mut ports = true;
            let mut sweep = true;
            for a in &args[1..] {
                if a == "--no-ports" { ports = false; }
                if a == "--no-sweep" { sweep = false; }
            }
            match core::pick_lan(false) {
                Ok(lan) => {
                    println!("  LAN: {}  {}  gateway {}", lan.description, lan.network(),
                             lan.gateway.clone().unwrap_or_else(|| "-".into()));
                    let mut sc = scanner::Scanner::new(lan, None);
                    let (devices, findings) = sc.run(sweep, ports);
                    print_devices(&devices);
                    println!("\n  findings: {}", findings.len());
                    for f in &findings {
                        println!("  [{:<8} {:<9}] {}", f.severity, f.confidence, f.title);
                        println!("      device: {}", f.device_key);
                    }
                }
                Err(e) => {
                    eprintln!("  {e}");
                    std::process::exit(2);
                }
            }
        }
        "block" => {
            if args.len() < 2 { eprintln!("  usage: block <ip> [--ports 1,2]"); std::process::exit(3); }
            let mut ports: Vec<u16> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--ports" && i + 1 < args.len() {
                    ports = args[i + 1].split(',').filter_map(|p| p.trim().parse().ok()).collect();
                    i += 2;
                } else { i += 1; }
            }
            match block::block(&args[1], ports, "both", "") {
                Ok(rule) => {
                    println!("  blocked {} ({})", rule.target_ip,
                             if rule.ports.is_empty() { "all ports".to_string() }
                             else { format!("ports {:?}", rule.ports) });
                    println!("  rule: {}", rule.rule_name());
                    println!("  note: blocks traffic between THIS machine and that device.");
                    std::process::exit(if block::verify(&rule) { 0 } else { 1 });
                }
                Err(e) => {
                    let code = if e.contains("Administrator") { 4 } else { 3 };
                    eprintln!("  cannot do that: {e}");
                    std::process::exit(code);
                }
            }
        }
        "close-port" => {
            if args.len() < 3 { eprintln!("  usage: close-port <ip> <port>"); std::process::exit(3); }
            let port: u16 = match args[2].parse() {
                Ok(p) => p,
                Err(_) => { eprintln!("  '{}' is not a port", args[2]); std::process::exit(3); }
            };
            match block::close_port(&args[1], port, "") {
                Ok(rule) => {
                    println!("  port {} on {} is now unreachable from this machine", port, args[1]);
                    println!("  rule: {}", rule.rule_name());
                    println!("  note: this does not close a socket on that device.");
                    std::process::exit(if block::verify(&rule) { 0 } else { 1 });
                }
                Err(e) => {
                    eprintln!("  cannot do that: {e}");
                    std::process::exit(4);
                }
            }
        }
        "unblock" => {
            if args.len() < 2 { eprintln!("  usage: unblock <ip>"); std::process::exit(3); }
            let n = block::unblock(&args[1]);
            println!("  removed {n} rule(s) for {}", args[1]);
        }
        "rules" => {
            println!("  elevated: {}", block::is_elevated());
        }
        other => { eprintln!("  unknown command '{other}'"); std::process::exit(1); }
    }
}

fn print_devices(devices: &[scanner::Device]) {
    println!("  {:<8} {:<16} {:<18} {:<22} {:<20} PORTS", "STATE", "IP", "MAC", "VENDOR", "LAST SEEN");
    for d in devices {
        let ports = if d.open_ports.is_empty() { "-".to_string() }
                    else { d.open_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",") };
        let seen = if d.last_seen.len() >= 19 { &d.last_seen[..19] } else { d.last_seen.as_str() };
        println!("  {:<8} {:<16} {:<18} {:<22} {:<20} {}",
                 d.state, d.ip, d.mac.clone().unwrap_or_else(|| "-".into()),
                 d.vendor, seen, ports);
    }
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for d in devices { *counts.entry(d.state.as_str()).or_insert(0) += 1; }
    print!("\n  ");
    for (k, v) in counts { print!("{k}={v}  "); }
    println!();
}
