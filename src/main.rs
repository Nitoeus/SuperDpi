#![windows_subsystem = "windows"]

mod divert;
mod engine;
mod tray;

use eframe::egui;
use engine::{Engine, Log, Stats};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use superdpi::sysdns::{self, GoogleDns};
use superdpi::update::{self, Version};
use superdpi::{autostart, profile};
use tray::{Instance, Requests, Tray};

const ACCENT: egui::Color32 = egui::Color32::from_rgb(226, 92, 8);
const GREEN: egui::Color32 = egui::Color32::from_rgb(67, 181, 129);
const RED: egui::Color32 = egui::Color32::from_rgb(237, 66, 69);
const MUTED: egui::Color32 = egui::Color32::from_rgb(148, 155, 164);
const CARD: egui::Color32 = egui::Color32::from_rgb(43, 45, 49);
const BG: egui::Color32 = egui::Color32::from_rgb(30, 31, 34);
const MAX_LOG: usize = 300;

fn app_icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")).expect("gömülü simge")
}

/// Doğrulanmış kurulum dosyası; uygulama tamamen kapandıktan sonra `main` çalıştırır.
type PendingSetup = Arc<Mutex<Option<PathBuf>>>;

#[derive(Clone)]
enum Update {
    None,
    Available(Version),
    Downloading(Version),
    Failed(Version, String),
}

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
    google_dns: bool,
    dns: Option<GoogleDns>,
    autostart: bool,
    tray: Option<Tray>,
    req: Arc<Requests>,
    hidden: bool,
    /// Tepsi bildirimi her çalıştırmada bir kez gösterilir.
    notified: bool,
    update: Arc<Mutex<Update>>,
    update_notified: bool,
    setup: PendingSetup,
    logo: egui::TextureHandle,
    /// İlk kare çizildikten sonra tepsiye in (`--tray`).
    hide_after_first_frame: bool,
}

fn exe_sibling(name: &str) -> Option<PathBuf> {
    Some(std::env::current_exe().ok()?.with_file_name(name))
}

/// Yalnızca kurulu sürümde: taşınabilir sürüm sürüm sayfasına yönlendirilir.
fn setup_path() -> Option<PathBuf> {
    exe_sibling("unins000.exe").filter(|p| p.exists())?;
    exe_sibling("superdpi-setup.exe")
}

fn dns_backup_path() -> Option<PathBuf> {
    exe_sibling("superdpi-dns.txt")
}

/// İlk satır profil numarası, sonrakiler `anahtar=değer`.
fn load_config() -> (u8, bool) {
    let s = exe_sibling("superdpi.cfg").and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default();
    let profile = s
        .lines()
        .next()
        .and_then(|l| l.trim().parse().ok())
        .filter(|id| profile::get(*id).is_some())
        .unwrap_or(1);
    (profile, !s.lines().any(|l| l.trim() == "google_dns=0"))
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, instance: Instance, start_in_tray: bool, setup: PendingSetup) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BG;
        visuals.window_fill = BG;
        visuals.selection.bg_fill = ACCENT;
        visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(6);
        visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(6);
        visuals.widgets.active.corner_radius = egui::CornerRadius::same(6);
        cc.egui_ctx.set_visuals(visuals);

        let (tx, rx) = channel();
        let log = Log { tx, verbose: Arc::new(AtomicBool::new(false)) };
        let req = Arc::new(Requests::default());
        instance.listen(cc.egui_ctx.clone(), req.clone());
        let tray = Tray::new(&cc.egui_ctx, req.clone())
            .map_err(|e| log.info(format!("Tepsi simgesi oluşturulamadı: {e}")))
            .ok();
        let (profile, google_dns) = load_config();
        let autostart = autostart::is_enabled();
        let mut app = App {
            engine: None,
            profile,
            log,
            rx,
            lines: VecDeque::new(),
            stats: Arc::new(Stats::default()),
            error: None,
            log_file: std::env::current_exe()
                .ok()
                .and_then(|p| std::fs::File::create(p.with_file_name("superdpi.log")).ok()),
            started: std::time::Instant::now(),
            google_dns,
            dns: None,
            autostart,
            tray,
            req,
            hidden: false,
            notified: false,
            update: Arc::new(Mutex::new(Update::None)),
            update_notified: false,
            setup,
            logo: {
                let i = app_icon();
                let img = egui::ColorImage::from_rgba_unmultiplied([i.width as usize, i.height as usize], &i.rgba);
                let opts = egui::TextureOptions::LINEAR.with_mipmap_mode(Some(egui::TextureFilter::Linear));
                cc.egui_ctx.load_texture("logo", img, opts)
            },
            hide_after_first_frame: false,
        };
        if autostart && !start_in_tray {
            // Klasör taşınmış olabilir: görevdeki yolu tazele.
            app.set_autostart(true);
        }
        app.start();
        app.watch_updates();
        // Hata varsa gizlenme: kullanıcı görsün.
        app.hide_after_first_frame = start_in_tray && app.error.is_none();
        app
    }

    fn save_config(&self) {
        if let Some(p) = exe_sibling("superdpi.cfg") {
            let _ = std::fs::write(p, format!("{}\ngoogle_dns={}\n", self.profile, self.google_dns as u8));
        }
    }

    fn watch_updates(&self) {
        // Önceki güncellemeden kalan kurulum dosyası.
        if let Some(p) = setup_path() {
            let _ = std::fs::remove_file(p);
        }
        let (state, log) = (self.update.clone(), self.log.clone());
        std::thread::spawn(move || loop {
            let wait = match update::check() {
                Ok(Some(v)) => {
                    log.info(format!("Yeni sürüm var: {v}"));
                    *state.lock().unwrap() = Update::Available(v);
                    return;
                }
                Ok(None) => 24 * 60 * 60,
                // Açılışta ağ henüz hazır olmayabilir.
                Err(e) => {
                    log.debug(|| format!("Sürüm denetimi başarısız: {e}"));
                    10 * 60
                }
            };
            std::thread::sleep(Duration::from_secs(wait));
        });
    }

    fn begin_update(&self, v: Version) {
        let Some(dst) = setup_path() else { return update::open_release_page() };
        *self.update.lock().unwrap() = Update::Downloading(v);
        let (state, log, setup, req) = (self.update.clone(), self.log.clone(), self.setup.clone(), self.req.clone());
        std::thread::spawn(move || match update::download(v, &dst) {
            Ok(p) => {
                *setup.lock().unwrap() = Some(p);
                req.quit.store(true, Ordering::SeqCst);
            }
            Err(e) => {
                log.info(format!("Güncelleme indirilemedi: {e}"));
                *state.lock().unwrap() = Update::Failed(v, e);
            }
        });
    }

    fn update_banner(&self, ui: &mut egui::Ui) {
        let state = self.update.lock().unwrap().clone();
        let (v, text, button) = match state {
            Update::None => return,
            Update::Available(v) => (v, format!("Yeni sürüm var: {v}"), Some("Güncelle")),
            Update::Downloading(v) => (v, format!("{v} indiriliyor, bitince uygulama yeniden açılacak..."), None),
            Update::Failed(v, e) => (v, format!("Güncelleme indirilemedi: {e}"), Some("Tekrar dene")),
        };
        egui::Frame::new().fill(CARD).corner_radius(8).inner_margin(10).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new(text).color(egui::Color32::WHITE));
                if button.is_some_and(|b| ui.button(b).clicked()) {
                    self.begin_update(v);
                }
            });
        });
        ui.add_space(10.0);
    }

    fn set_autostart(&mut self, on: bool) {
        let r = if on {
            std::env::current_exe().map_err(|e| e.to_string()).and_then(|exe| autostart::enable(&exe))
        } else {
            autostart::disable()
        };
        match r {
            Ok(()) => self.autostart = on,
            Err(e) => self.log.info(format!("Windows ile başlatma ayarlanamadı: {e}")),
        }
    }

    /// Google DNS'i motorun durumuna ve ayara göre açar veya geri alır.
    fn sync_dns(&mut self) {
        let want = self.google_dns && self.engine.is_some();
        if want && self.dns.is_none() {
            let log = self.log.clone();
            self.dns = dns_backup_path().map(|f| GoogleDns::start(f, move |s| log.info(s)));
        } else if !want {
            if self.dns.take().is_none() {
                // Önceki çalıştırma geri alamadan kapandıysa (ör. çökme) şimdi geri al.
                if let Some(f) = dns_backup_path() {
                    sysdns::restore(&f, &|s| self.log.info(s));
                }
            }
        }
    }

    fn hide(&mut self, ctx: &egui::Context) {
        self.hidden = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
    }

    fn show(&mut self, ctx: &egui::Context) {
        self.hidden = false;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    fn start(&mut self) {
        self.start_engine();
        self.sync_dns();
    }

    fn stop(&mut self) {
        self.stop_engine();
        self.sync_dns();
    }

    fn start_engine(&mut self) {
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

    fn stop_engine(&mut self) {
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
    /// Pencere tepside gizliyken de çağrılır.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_logs();
        ctx.request_repaint_after(Duration::from_millis(300));
        let running = self.engine.is_some();
        if let Some(t) = &mut self.tray {
            t.set_running(running);
            t.tick();
        }
        if self.hidden && !self.update_notified {
            if let (Update::Available(v), Some(t)) = (&*self.update.lock().unwrap(), &self.tray) {
                t.notify("SuperDpi güncellemesi var", &format!("{v} sürümünü kurmak için pencereyi açıp Güncelle'ye basın."));
                self.update_notified = true;
            }
        }
        if self.req.quit.swap(false, Ordering::SeqCst) {
            self.tray = None; // Aşağıdaki kapatma isteği tepsiye çevrilmesin.
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if self.req.show.swap(false, Ordering::SeqCst) {
            self.show(ctx);
            return;
        }
        if self.tray.is_none() {
            return;
        }
        let (close, minimized) = ctx.input(|i| (i.viewport().close_requested(), i.viewport().minimized == Some(true)));
        if close {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
        if (close || minimized) && !self.hidden {
            self.hide(ctx);
            if !std::mem::replace(&mut self.notified, true) {
                if let Some(t) = &self.tray {
                    t.notify_hidden();
                }
            }
        }
    }

    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = root.ctx().clone();
        if std::mem::take(&mut self.hide_after_first_frame) && self.tray.is_some() {
            self.hide(&ctx);
        }
        let running = self.engine.is_some();

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG).inner_margin(18))
            .show(root, |ui| {
                ui.horizontal(|ui| {
                    ui.add(egui::Image::new(&self.logo).fit_to_exact_size(egui::vec2(34.0, 34.0)));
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

                self.update_banner(ui);

                let (label, fill) = if running { ("Durdur", RED) } else { ("Başlat", ACCENT) };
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
                        self.save_config();
                        if running {
                            self.stop_engine();
                            self.start();
                        }
                    }
                });
                ui.add_space(6.0);
                if ui
                    .checkbox(&mut self.google_dns, "Google DNS kullan")
                    .on_hover_text("Çalışırken, DNS'i otomatik olan ağlara 8.8.8.8 / 8.8.4.4 yazar; durdurunca geri alır. Elle girilmiş DNS'e dokunmaz.")
                    .changed()
                {
                    self.save_config();
                    self.sync_dns();
                }
                let mut auto = self.autostart;
                if ui
                    .checkbox(&mut auto, "Windows ile başlat")
                    .on_hover_text("Oturum açılınca tepside başlar.")
                    .changed()
                {
                    self.set_autostart(auto);
                }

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
                    let h = (ui.available_height() - 58.0).max(60.0);
                    egui::ScrollArea::vertical().max_height(h).stick_to_bottom(true).auto_shrink([false, false]).show(ui, |ui| {
                        for l in &self.lines {
                            ui.label(egui::RichText::new(l).monospace().size(11.5).color(egui::Color32::from_gray(200)));
                        }
                    });
                });
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new("İpucu: Discord'u tepsiden tamamen kapatıp yeniden açın. Çalışmazsa başka profil deneyin. Pencere kapatılınca tepside çalışır; çıkmak için tepsi simgesine sağ tıklayın.")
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
    let has = |flag: &str| std::env::args().skip(1).any(|a| a == flag);
    if has("--uninstall") {
        // Kaldırıcı çağırır: sistemde iz bırakma.
        let _ = autostart::disable();
        if let Some(f) = dns_backup_path() {
            sysdns::restore(&f, &|_| {});
        }
        return Ok(());
    }
    let start_in_tray = has("--tray");
    let Some(instance) = Instance::acquire(!start_in_tray) else { return Ok(()) };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("SuperDpi")
            .with_icon(app_icon())
            .with_inner_size([440.0, 690.0])
            .with_min_inner_size([380.0, 590.0]),
        ..Default::default()
    };
    let setup = PendingSetup::default();
    let pending = setup.clone();
    let result = eframe::run_native(
        "SuperDpi",
        options,
        Box::new(move |cc| Ok(Box::new(App::new(cc, instance, start_in_tray, setup)))),
    );
    // Motor durdu, DNS geri alındı; dosyalar artık kullanımda değil.
    if let Some(p) = pending.lock().unwrap().take() {
        let _ = std::process::Command::new(p).args(["/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]).spawn();
    }
    result
}
