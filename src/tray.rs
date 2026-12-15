//! Sistem tepsisi simgesi ve tek kopya denetimi.

use eframe::egui;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use superdpi::sysdns::wide;
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, HANDLE};
use windows_sys::Win32::UI::Shell::{Shell_NotifyIconW, NIF_INFO, NIIF_INFO, NIM_MODIFY, NOTIFYICONDATAW};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, RegSetKeyValueW, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
    RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject, INFINITE};

/// Başka iş parçacıklarından gelen istekler; `App::logic` okur.
#[derive(Default)]
pub struct Requests {
    pub show: AtomicBool,
    pub quit: AtomicBool,
}

pub struct Tray {
    icon: TrayIcon,
    running: bool,
    promote_at: Option<Instant>,
}

fn icon(running: bool) -> Icon {
    let png: &[u8] =
        if running { include_bytes!("../assets/tray-on.png") } else { include_bytes!("../assets/tray-off.png") };
    let i = eframe::icon_data::from_png_bytes(png).expect("gömülü simge");
    Icon::from_rgba(i.rgba, i.width, i.height).expect("geçerli simge boyutu")
}

/// Windows 11 yeni tepsi simgelerini `^` menüsüne gizler. Kullanıcı bu simge için henüz seçim
/// yapmadıysa (`IsPromoted` yok) görev çubuğunda gösterilsin; yaptıysa dokunma.
/// Kayıt, simge eklendikten kısa süre sonra Explorer tarafından oluşturulur.
/// Dönüş: değer yazıldıysa true.
fn promote() -> bool {
    let Ok(exe) = std::env::current_exe() else { return false };
    let exe = exe.to_string_lossy().to_lowercase();
    let root = wide(r"Control Panel\NotifyIconSettings");
    let mut written = false;
    unsafe {
        let mut key = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, root.as_ptr(), 0, KEY_READ, &mut key) != 0 {
            return false; // Windows 10: bu ayar yok.
        }
        for i in 0.. {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            let null: *mut u8 = std::ptr::null_mut();
            if RegEnumKeyExW(key, i, name.as_mut_ptr(), &mut len, null.cast(), null.cast(), null.cast(), null.cast()) != 0 {
                break;
            }
            let mut path = [0u16; 1024];
            let mut size = std::mem::size_of_val(&path) as u32;
            let value = wide("ExecutablePath");
            let r = RegGetValueW(key, name.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ, null.cast(), path.as_mut_ptr().cast(), &mut size);
            if r != 0 || !same_exe(String::from_utf16_lossy(&path[..size as usize / 2]).trim_end_matches('\0'), &exe) {
                continue;
            }
            let value = wide("IsPromoted");
            if RegGetValueW(key, name.as_ptr(), value.as_ptr(), RRF_RT_REG_DWORD, null.cast(), null.cast(), null.cast()) == ERROR_FILE_NOT_FOUND {
                let on = 1u32;
                written |= RegSetKeyValueW(key, name.as_ptr(), value.as_ptr(), REG_DWORD, (&on as *const u32).cast(), 4) == 0;
            }
        }
        RegCloseKey(key);
    }
    written
}

/// Explorer `C:\Program Files` gibi klasörleri `{GUID}` olarak yazar; kalan kısım karşılaştırılır.
fn same_exe(stored: &str, exe_lower: &str) -> bool {
    let s = stored.to_lowercase();
    match s.strip_prefix('{').and_then(|r| r.split_once('}')) {
        Some((_, rest)) => !rest.is_empty() && exe_lower.ends_with(rest),
        None => s == exe_lower,
    }
}

fn tooltip(running: bool) -> &'static str {
    if running { "SuperDpi: çalışıyor" } else { "SuperDpi: durduruldu" }
}

impl Tray {
    /// Pencere iş parçacığında çağrılmalı.
    pub fn new(ctx: &egui::Context, req: Arc<Requests>) -> Result<Tray, String> {
        let show = MenuItem::new("Göster", true, None);
        let quit = MenuItem::new("Çıkış", true, None);
        let menu = Menu::new();
        menu.append_items(&[&show, &quit]).map_err(|e| e.to_string())?;
        let icon = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_icon(icon(false))
            .with_tooltip(tooltip(false))
            .build()
            .map_err(|e| e.to_string())?;

        let (quit_id, c, r) = (quit.id().clone(), ctx.clone(), req.clone());
        MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| {
            let flag = if e.id == quit_id { &r.quit } else { &r.show };
            flag.store(true, Ordering::SeqCst);
            c.request_repaint();
        })));
        let c = ctx.clone();
        TrayIconEvent::set_event_handler(Some(move |e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                req.show.store(true, Ordering::SeqCst);
                c.request_repaint();
            }
        }));
        Ok(Tray { icon, running: false, promote_at: Some(Instant::now() + Duration::from_secs(2)) })
    }

    /// Windows 11 yeni simgeleri `^` menüsüne gizler; uygulama kapandı sanılmasın.
    pub fn notify_hidden(&self) {
        self.notify(
            "SuperDpi arka planda çalışıyor",
            "Simge saatin yanında (yoksa ^ menüsünde). Açmak için tıklayın, çıkmak için sağ tıklayın.",
        );
    }

    pub fn notify(&self, title: &str, text: &str) {
        let mut n = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.icon.window_handle().cast(),
            uFlags: NIF_INFO,
            dwInfoFlags: NIIF_INFO,
            ..Default::default()
        };
        let copy = |dst: &mut [u16], s: &str| {
            let s = wide(s);
            debug_assert!(s.len() <= dst.len());
            dst[..s.len()].copy_from_slice(&s);
        };
        copy(&mut n.szInfoTitle, title);
        copy(&mut n.szInfo, text);
        // tray-icon simge numarasını dışarı vermiyor; pencerede tek simge var, ilk eşleşen odur.
        for id in 0..16 {
            n.uID = id;
            if unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) } != 0 {
                break;
            }
        }
    }

    /// Her karede çağrılır; simge kaydı oluşunca bir kez çalışır.
    pub fn tick(&mut self) {
        if self.promote_at.is_some_and(|t| Instant::now() >= t) {
            self.promote_at = None;
            if promote() {
                // Explorer ayarı simge yeniden eklenince okur.
                let _ = self.icon.set_visible(false);
                let _ = self.icon.set_visible(true);
            }
        }
    }

    pub fn set_running(&mut self, running: bool) {
        if running != self.running {
            self.running = running;
            let _ = self.icon.set_icon(Some(icon(running)));
            let _ = self.icon.set_tooltip(Some(tooltip(running)));
        }
    }
}

/// Uygulama tepside gizliyken yeniden açılırsa ikinci motor başlamasın, pencere gösterilsin.
pub struct Instance(HANDLE);

// Olay tutamacı iş parçacıkları arasında paylaşılabilir; süreç bitene kadar kapatılmaz.
unsafe impl Send for Instance {}

impl Instance {
    /// Zaten çalışan bir kopya varsa `None`; `show` ise o kopyanın penceresi açılır.
    pub fn acquire(show: bool) -> Option<Instance> {
        // Yöneticisiz deneme derlemesi, çalışan gerçek kopyayla karışmasın (bkz. build.rs).
        let name = wide(if option_env!("SUPERDPI_NO_ADMIN").is_some() {
            "Local\\SuperDpi.Show.Test"
        } else {
            "Local\\SuperDpi.Show"
        });
        unsafe {
            let h = CreateEventW(std::ptr::null(), 0, 0, name.as_ptr());
            if GetLastError() == ERROR_ALREADY_EXISTS && !h.is_null() {
                if show {
                    SetEvent(h);
                }
                return None;
            }
            Some(Instance(h))
        }
    }

    pub fn listen(self, ctx: egui::Context, req: Arc<Requests>) {
        std::thread::spawn(move || {
            let me = self;
            while unsafe { WaitForSingleObject(me.0, INFINITE) } == 0 {
                req.show.store(true, Ordering::SeqCst);
                ctx.request_repaint();
            }
        });
    }
}
