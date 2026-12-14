#![windows_subsystem = "windows"]

mod divert;
mod engine;

use eframe::egui;
use engine::{Engine, Log, Stats};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Duration;
use superdpi::profile;

const BLURPLE: egui::Color32 = egui::Color32::from_rgb(88, 101, 242);
const GREEN: egui::Color32 = egui::Color32::from_rgb(67, 181, 129);
const RED: egui::Color32 = egui::Color32::from_rgb(237, 66, 69);
const MUTED: egui::Color32 = egui::Color32::from_rgb(148, 155, 164);
const CARD: egui::Color32 = egui::Color32::from_rgb(43, 45, 49);
const BG: egui::Color32 = egui::Color32::from_rgb(30, 31, 34);
const MAX_LOG: usize = 300;

struct App {
    engine: Option<Engine>,
    profile: u8,
    log: Log,
    rx: Receiver<String>,
    lines: VecDeque<String>,
    stats: Arc<Stats>,
    error: Option<String>,
    log_file: Option<std::fs::File>,
    started: std::time::Instant,
}

fn config_path() -> Option<PathBuf> {
    Some(std::env::current_exe().ok()?.with_file_name("superdpi.cfg"))
}

fn load_profile() -> u8 {
    config_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| s.trim().parse().ok())
        .filter(|id| profile::get(*id).is_some())
        .unwrap_or(1)
}

fn save_profile(id: u8) {
    if let Some(p) = config_path() {
        let _ = std::fs::write(p, id.to_string());
    }
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BG;
        visuals.window_fill = BG;
        visuals.selection.bg_fill = BLURPLE;
        visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(6);
        visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(6);
        visuals.widgets.active.corner_radius = egui::CornerRadius::same(6);
        cc.egui_ctx.set_visuals(visuals);

        let (tx, rx) = channel();
        let mut app = App {
            engine: None,
            profile: load_profile(),
            log: Log { tx, verbose: Arc::new(AtomicBool::new(false)) },
            rx,
            lines: VecDeque::new(),
            stats: Arc::new(Stats::default()),
            error: None,
            log_file: std::env::current_exe()
                .ok()
                .and_then(|p| std::fs::File::create(p.with_file_name("superdpi.log")).ok()),
            started: std::time::Instant::now(),
        };
        app.start();
        app
    }

    fn start(&mut self) {
        let p = profile::get(self.profile).expect("geçerli profil");
        self.stats = Arc::new(Stats::default());
        match Engine::start(p, self.log.clone(), self.stats.clone()) {
            Ok(e) => {
                self.engine = Some(e);
                self.error = None;
                // Motor oturduktan sonra kendiliğinden bağlantı testi.
                let log = self.log.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_secs(3));
                    engine::self_test(log);
                });
            }
            Err(e) => {
                self.log.info(format!("WinDivert açılamadı: {e}"));
                self.error = Some(format!(
                    "WinDivert açılamadı: {e}\nYönetici olarak çalıştırın; WinDivert.dll ve WinDivert64.sys exe ile aynı klasörde olmalı. Antivirüs engelliyor olabilir."
                ));
            }
        }
    }

    fn stop(&mut self) {
        if let Some(e) = self.engine.take() {
            e.stop();
            self.log.info("Durduruldu");
        }
    }

    fn drain_logs(&mut self) {
        while let Ok(l) = self.rx.try_recv() {
            let l = format!("[{:8.3}] {l}", self.started.elapsed().as_secs_f64());
            if let Some(f) = &mut self.log_file {
                use std::io::Write;
                let _ = writeln!(f, "{l}");
            }
            if self.lines.len() >= MAX_LOG {
                self.lines.pop_front();
            }
            self.lines.push_back(l);
        }
    }

    fn stat(ui: &mut egui::Ui, label: &str, value: u64) {
        egui::Frame::new()
            .fill(CARD)
            .corner_radius(8)
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(egui::RichText::new(value.to_string()).size(22.0).strong().color(egui::Color32::WHITE));
                ui.label(egui::RichText::new(label).size(12.0).color(MUTED));
            });
    }
}

impl eframe::App for App {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = root.ctx().clone();
        self.drain_logs();
        ctx.request_repaint_after(Duration::from_millis(300));
        let running = self.engine.is_some();

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG).inner_margin(18))
            .show(root, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("SuperDpi").size(26.0).strong().color(egui::Color32::WHITE));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (color, text) = match (running, &self.error) {
                            (true, _) => (GREEN, "Çalışıyor"),
                            (false, Some(_)) => (RED, "Hata"),
                            _ => (MUTED, "Durduruldu"),
                        };
                        ui.label(egui::RichText::new(text).color(color).strong());
                        let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                        ui.painter().circle_filled(r.center(), 5.0, color);
                    });
                });
                ui.label(egui::RichText::new("Yalnızca Discord trafiği için DPI aşma").color(MUTED));
                ui.add_space(14.0);

                let (label, fill) = if running { ("Durdur", RED) } else { ("Başlat", BLURPLE) };
                let btn = egui::Button::new(egui::RichText::new(label).size(18.0).strong().color(egui::Color32::WHITE))
                    .fill(fill)
                    .corner_radius(8)
                    .min_size(egui::vec2(ui.available_width(), 46.0));
                if ui.add(btn).clicked() {
                    if running { self.stop() } else { self.start() }
                }
                ui.add_space(6.0);
                let test = egui::Button::new("Bağlantı testi").min_size(egui::vec2(ui.available_width(), 30.0));
                if ui.add_enabled(running, test).clicked() {
                    self.log.info("Bağlantı testi başlıyor...");
                    engine::self_test(self.log.clone());
                }
                ui.add_space(10.0);

                ui.horizontal(|ui| {
                    ui.label("Profil");
                    let current = profile::get(self.profile).map(|p| format!("{}  {}", p.id, p.name)).unwrap_or_default();
                    let before = self.profile;
                    egui::ComboBox::from_id_salt("profile")
                        .selected_text(current)
                        .width(ui.available_width())
                        .show_ui(ui, |ui| {
                            for p in profile::all() {
                                ui.selectable_value(&mut self.profile, p.id, format!("{}  {}", p.id, p.name));
                            }
                        });
                    if self.profile != before {
                        save_profile(self.profile);
                        if running {
                            self.stop();
                            self.start();
                        }
                    }
                });

                if let Some(err) = &self.error {
                    ui.add_space(8.0);
                    egui::Frame::new().fill(egui::Color32::from_rgb(70, 30, 32)).corner_radius(8).inner_margin(10).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(egui::RichText::new(err).color(egui::Color32::WHITE));
                    });
                }

                ui.add_space(12.0);
                let s = &self.stats;
                ui.columns(2, |c| {
                    App::stat(&mut c[0], "DNS cevabı", s.dns.load(Ordering::Relaxed));
                    App::stat(&mut c[1], "TLS desync", s.tls.load(Ordering::Relaxed));
                });
                ui.add_space(6.0);
                ui.columns(2, |c| {
                    App::stat(&mut c[0], "QUIC düşürülen", s.quic.load(Ordering::Relaxed));
                    App::stat(&mut c[1], "Ses bağlantısı", s.voice.load(Ordering::Relaxed));
                });

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("Kayıt").strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let mut v = self.log.verbose.load(Ordering::Relaxed);
                        if ui.checkbox(&mut v, "Ayrıntılı").changed() {
                            self.log.verbose.store(v, Ordering::Relaxed);
                        }
                        if ui.small_button("Temizle").clicked() {
                            self.lines.clear();
                        }
                    });
                });
                egui::Frame::new().fill(CARD).corner_radius(8).inner_margin(8).show(ui, |ui| {
                    let h = (ui.available_height() - 30.0).max(80.0);
                    egui::ScrollArea::vertical().max_height(h).stick_to_bottom(true).auto_shrink([false, false]).show(ui, |ui| {
                        for l in &self.lines {
                            ui.label(egui::RichText::new(l).monospace().size(11.5).color(egui::Color32::from_gray(200)));
                        }
                    });
                });
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new("İpucu: Discord'u tepsiden tamamen kapatıp yeniden açın. Çalışmazsa başka profil deneyin.")
                        .size(11.5)
                        .color(MUTED),
                );
            });
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.stop();
        self.drain_logs();
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("SuperDpi")
            .with_inner_size([440.0, 620.0])
            .with_min_inner_size([380.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native("SuperDpi", options, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}
