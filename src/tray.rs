//! Sistem tepsisi simgesi ve tek kopya denetimi.

use eframe::egui;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use superdpi::sysdns::wide;
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::UI::Shell::{Shell_NotifyIconW, NIF_INFO, NIIF_INFO, NIM_MODIFY, NOTIFYICONDATAW};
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
}

fn circle(running: bool) -> Icon {
    const N: i32 = 32;
    let [r, g, b] = if running { [67, 181, 129] } else { [148, 155, 164] };
    let mut px = Vec::with_capacity((N * N * 4) as usize);
    for y in 0..N {
        for x in 0..N {
            let (dx, dy) = (2 * x + 1 - N, 2 * y + 1 - N);
            let inside = dx * dx + dy * dy <= (N - 2) * (N - 2);
            px.extend_from_slice(&[r, g, b, if inside { 255 } else { 0 }]);
        }
    }
    Icon::from_rgba(px, N as u32, N as u32).expect("geçerli simge boyutu")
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
            .with_icon(circle(false))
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
        Ok(Tray { icon, running: false })
    }

    /// Windows 11 yeni simgeleri `^` menüsüne gizler; uygulama kapandı sanılmasın.
    pub fn notify_hidden(&self) {
        self.notify(
            "SuperDpi arka planda çalışıyor",
            "Simge saatin yanındaki ^ menüsünde. Açmak için tıklayın, çıkmak için sağ tıklayın.",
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

    pub fn set_running(&mut self, running: bool) {
        if running != self.running {
            self.running = running;
            let _ = self.icon.set_icon(Some(circle(running)));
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
