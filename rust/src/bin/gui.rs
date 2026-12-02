//! LanGuard GUI (Rust / egui 0.37).
//!
//! egui 0.37 replaced `App::update(&mut self, ctx)` with `App::ui(&mut self, ui, frame)` and
//! collapsed `TopBottomPanel`/`SidePanel` into `egui::Panel::top/bottom(id_salt)`. Reading the
//! crate source rather than recalling the API is what makes this compile.
//!
//! Scanning runs on a worker thread that publishes into a shared snapshot; the UI only reads
//! it. A /24 scan takes a few seconds and doing it inline freezes the window.

use eframe::egui;
use languard::{block, core, scanner};
use std::sync::{Arc, Mutex};

#[derive(Default, Clone)]
struct Snap {
    log: Vec<String>,
    devices: Vec<DevRow>,
    findings: Vec<(String, String, String, String)>,
    counts: (usize, usize, usize),
    lan: String,
    elevated: bool,
    scanning: bool,
}

#[derive(Clone)]
struct DevRow {
    state: String,
    ip: String,
    mac: String,
    vendor: String,
    seen: String,
    ports: String,
}

struct App {
    snap: Arc<Mutex<Snap>>,
    filter: String,
    selected: Option<usize>,
    notice: Option<String>,
}

fn main() -> eframe::Result<()> {
    let snap = Arc::new(Mutex::new(Snap {
        elevated: block::is_elevated(),
        ..Default::default()
    }));

    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 720.0])
            .with_min_inner_size([820.0, 520.0])
            .with_title(format!("{} {}", core::APP, core::VERSION)),
        ..Default::default()
    };

    eframe::run_native(
        "LanGuard",
        opts,
        Box::new(move |_cc| {
            {
                let mut s = snap.lock().unwrap();
                match core::pick_lan(false) {
                    Ok(lan) => {
                        s.lan = format!(
                            "{}   {}   gateway {}",
                            lan.description,
                            lan.network(),
                            lan.gateway.clone().unwrap_or_else(|| "-".into())
                        )
                    }
                    Err(e) => s.lan = e,
                }
                let inv = scanner::Inventory::new(None);
                fill(&mut s, inv.all(), Vec::new());
            }
            Ok(Box::new(App {
                snap,
                filter: "all".into(),
                selected: None,
                notice: None,
            }))
        }),
    )
}

fn fill(s: &mut Snap, devices: Vec<scanner::Device>, findings: Vec<scanner::Finding>) {
    s.counts = (0, 0, 0);
    s.devices.clear();
    for d in &devices {
        match d.state.as_str() {
            "active" => s.counts.0 += 1,
            "idle" => s.counts.1 += 1,
            _ => s.counts.2 += 1,
        }
        s.devices.push(DevRow {
            state: d.state.clone(),
            ip: d.ip.clone(),
            mac: d.mac.clone().unwrap_or_else(|| "—".into()),
            vendor: if d.vendor.is_empty() { "—".into() } else { d.vendor.clone() },
            seen: d.last_seen.chars().take(19).collect::<String>().replace('T', " "),
            ports: if d.open_ports.is_empty() {
                "—".into()
            } else {
                d.open_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",")
            },
        });
    }
    s.findings = findings
        .iter()
        .map(|f| (f.severity.clone(), f.confidence.clone(), f.title.clone(), f.device_key.clone()))
        .collect();
}

fn log(s: &mut Snap, msg: impl Into<String>) {
    s.log.push(msg.into());
    if s.log.len() > 300 {
        s.log.remove(0);
    }
}

fn state_color(state: &str) -> egui::Color32 {
    match state {
        "active" => egui::Color32::from_rgb(74, 222, 128),
        "idle" => egui::Color32::from_rgb(210, 153, 34),
        _ => egui::Color32::GRAY,
    }
}

fn severity_color(sev: &str) -> egui::Color32 {
    match sev {
        "critical" => egui::Color32::from_rgb(255, 123, 114),
        "high" => egui::Color32::from_rgb(255, 166, 87),
        "medium" => egui::Color32::from_rgb(210, 153, 34),
        _ => egui::Color32::from_rgb(122, 167, 255),
    }
}

impl eframe::App for App {
    // egui 0.37: the entry point is `ui(&mut Ui, &mut Frame)`, not `update(&Context)`.
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        ui.set_max_width(ui.available_width());

        egui::Panel::top("header").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(core::APP);
                ui.label(egui::RichText::new(&self.snap.lock().unwrap().lan).weak().small());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (elevated, busy) = {
                        let s = self.snap.lock().unwrap();
                        (s.elevated, s.scanning)
                    };
                    let (txt, col) = if elevated {
                        ("Administrator — blocks enabled", state_color("active"))
                    } else {
                        ("Not elevated — read-only", state_color("idle"))
                    };
                    ui.colored_label(col, txt);
                    if ui.add_enabled(!busy, egui::Button::new("Scan network")).clicked() {
                        self.start_scan(ui.ctx());
                    }
                });
            });
        });

        egui::Panel::bottom("log").resizable(true).show(ui, |ui| {
            ui.label(egui::RichText::new("Log").strong());
            egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
                for line in &self.snap.lock().unwrap().log {
                    ui.label(egui::RichText::new(line).small().monospace());
                }
            });
        });

        egui::CentralPanel::default().show_inside(ui, |ui| {
            let s = self.snap.lock().unwrap().clone();

            ui.label(format!(
                "{} devices — active {}, idle {}, gone {}   |   findings {}",
                s.devices.len(),
                s.counts.0,
                s.counts.1,
                s.counts.2,
                s.findings.len()
            ));

            if !s.elevated {
                ui.colored_label(
                    state_color("idle"),
                    "Firewall blocks and port closure need Administrator. Requests will be \
                     refused by the system, not silently ignored.",
                );
            }

            if let Some(n) = &self.notice {
                ui.colored_label(severity_color("critical"), n);
            }

            ui.separator();

            ui.horizontal(|ui| {
                for f in ["all", "active", "idle", "gone"] {
                    if ui.selectable_label(self.filter == f, f).clicked() {
                        self.filter = f.to_string();
                    }
                }
                ui.separator();
                let can = self.selected.is_some() && s.elevated && !s.scanning;
                if ui.add_enabled(can, egui::Button::new("Close port 3389")).clicked() {
                    self.close_port(3389);
                }
                if ui.add_enabled(can, egui::Button::new("Block all traffic")).clicked() {
                    self.block_all();
                }
            });

            ui.separator();

            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("State").strong());
                ui.label(egui::RichText::new("      IP").strong());
                ui.label(egui::RichText::new("MAC").strong());
                ui.label(egui::RichText::new("Vendor").strong());
                ui.label(egui::RichText::new("Last seen").strong());
                ui.label(egui::RichText::new("Ports").strong());
            });

            egui::ScrollArea::vertical().show(ui, |ui| {
                let rows: Vec<(usize, DevRow)> = s
                    .devices
                    .iter()
                    .cloned()
                    .enumerate()
                    .filter(|(_, d)| self.filter == "all" || d.state == self.filter)
                    .collect();
                for (i, d) in rows {
                    let sel = self.selected == Some(i);
                    ui.horizontal(|ui| {
                        if ui
                            .selectable_label(
                                sel,
                                egui::RichText::new(&d.state).color(state_color(&d.state)),
                            )
                            .clicked()
                        {
                            self.selected = Some(i);
                        }
                        ui.monospace(egui::RichText::new(&d.ip));
                        ui.monospace(&d.mac);
                        ui.label(&d.vendor);
                        ui.label(&d.seen);
                        ui.monospace(&d.ports);
                    });
                }
            });
        });
    }
}

impl App {
    fn start_scan(&mut self, ctx: &egui::Context) {
        {
            let mut s = self.snap.lock().unwrap();
            if s.scanning {
                return;
            }
            s.scanning = true;
            log(&mut s, "starting scan…");
        }
        let snap = Arc::clone(&self.snap);
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let outcome = match core::pick_lan(false) {
                Ok(lan) => {
                    let mut sc = scanner::Scanner::new(lan, None);
                    Some(sc.run(true, true))
                }
                Err(e) => {
                    let mut s = snap.lock().unwrap();
                    log(&mut s, format!("scan failed: {e}"));
                    None
                }
            };
            {
                let mut s = snap.lock().unwrap();
                if let Some((devices, findings)) = outcome {
                    log(
                        &mut s,
                        format!(
                            "scan complete: {} devices, {} findings",
                            devices.len(),
                            findings.len()
                        ),
                    );
                    fill(&mut s, devices, findings);
                }
                s.scanning = false;
            }
            ctx.request_repaint();
        });
    }

    fn target_ip(&self) -> Option<String> {
        let s = self.snap.lock().unwrap();
        self.selected.and_then(|i| s.devices.get(i).map(|d| d.ip.clone()))
    }

    fn close_port(&mut self, port: u16) {
        let Some(ip) = self.target_ip() else { return };
        self.notice = Some(match block::close_port(&ip, port, "from GUI") {
            Ok(_) => format!("Port {port} on {ip} is now unreachable from this machine."),
            Err(e) => e,
        });
    }

    fn block_all(&mut self) {
        let Some(ip) = self.target_ip() else { return };
        self.notice = Some(match block::block(&ip, Vec::new(), "both", "from GUI") {
            Ok(_) => format!(
                "Blocked all traffic between this machine and {ip}. \
                 The device remains on the LAN."
            ),
            Err(e) => e,
        });
    }
}
