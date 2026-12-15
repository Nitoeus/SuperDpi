//! Sistem DNS'i: DNS'i otomatik (DHCP) olan bağdaştırıcılara geçici olarak Google DNS yazar.
//!
//! Elle DNS girilmiş bağdaştırıcılara dokunulmaz. Değiştirilenler önce dosyaya kaydedilir;
//! uygulama çökerse bir sonraki çalıştırma eski haline döndürebilir.

use std::ffi::CStr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Yeni bağlanan ağlar (ör. açılışta geç gelen Wi-Fi) bu aralıkla yakalanır.
const POLL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    fn servers(self) -> [&'static str; 2] {
        match self {
            Family::V4 => ["8.8.8.8", "8.8.4.4"],
            Family::V6 => ["2001:4860:4860::8888", "2001:4860:4860::8844"],
        }
    }
    fn netsh(self) -> &'static str {
        match self {
            Family::V4 => "ipv4",
            Family::V6 => "ipv6",
        }
    }
    fn service(self) -> &'static str {
        match self {
            Family::V4 => "Tcpip",
            Family::V6 => "Tcpip6",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct Entry {
    family: Family,
    guid: String,
}

fn parse_entries(s: &str) -> Vec<Entry> {
    s.lines()
        .filter_map(|l| {
            let (f, guid) = l.trim().split_once(' ')?;
            let family = match f {
                "4" => Family::V4,
                "6" => Family::V6,
                _ => return None,
            };
            Some(Entry { family, guid: guid.to_string() })
        })
        .collect()
}

fn format_entries(e: &[Entry]) -> String {
    e.iter().map(|e| format!("{} {}\n", if e.family == Family::V4 { 4 } else { 6 }, e.guid)).collect()
}

/// Kayıt defterindeki sunucu listesi (virgül veya boşlukla ayrılır) bizim yazdığımız mı?
/// İkinci sunucu eklenemeden kalınmış olabilir; ilk sunucu tek başına da kabul edilir.
fn is_ours(family: Family, list: &str) -> bool {
    let got: Vec<&str> = list.split([',', ' ']).filter(|s| !s.is_empty()).collect();
    let want = family.servers();
    got == want || got == want[..1]
}

struct Adapter {
    guid: String,
    name: String,
    index4: u32,
    index6: u32,
    /// Bağlı, gerçek (Ethernet/Wi-Fi/mobil) ve bu ailede ağ geçidi var.
    use4: bool,
    use6: bool,
}

fn adapters() -> Vec<Adapter> {
    let mut len = 32 * 1024u32;
    let mut buf: Vec<u64> = Vec::new();
    let mut ok = false;
    for _ in 0..4 {
        buf = vec![0; (len as usize).div_ceil(8)];
        let r = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_GATEWAYS,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        ok = r == 0;
        // ERROR_BUFFER_OVERFLOW: len güncellendi, yeniden dene.
        if r != 111 {
            break;
        }
    }
    let mut out = Vec::new();
    if !ok {
        return out;
    }
    let mut p = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    // Güvenlik: başarılı çağrı `buf` içinde geçerli bir bağlı liste bırakır.
    while let Some(a) = unsafe { p.as_ref() } {
        let (mut gw4, mut gw6) = (false, false);
        let mut g = a.FirstGatewayAddress;
        while let Some(gw) = unsafe { g.as_ref() } {
            let sa = gw.Address.lpSockaddr;
            match unsafe { (*sa).sa_family } {
                AF_INET => gw4 |= unsafe { (*sa.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr } != 0,
                AF_INET6 => gw6 |= unsafe { (*sa.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte } != [0; 16],
                _ => {}
            }
            g = gw.Next;
        }
        // IfOperStatusUp; Ethernet, Wi-Fi, WWANPP, WWANPP2.
        let real = a.OperStatus == 1 && matches!(a.IfType, 6 | 71 | 243 | 244);
        out.push(Adapter {
            guid: unsafe { CStr::from_ptr(a.AdapterName.cast()) }.to_string_lossy().into_owned(),
            name: unsafe { wide_ptr(a.FriendlyName) },
            index4: unsafe { a.Anonymous1.Anonymous.IfIndex },
            index6: a.Ipv6IfIndex,
            use4: real && gw4,
            use6: real && gw6,
        });
        p = a.Next;
    }
    out
}

unsafe fn wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let n = (0..).take_while(|&i| *p.add(i) != 0).count();
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Bağdaştırıcının elle girilmiş DNS değeri; yoksa (otomatik) boş.
fn static_dns(family: Family, guid: &str, value: &str) -> String {
    let key = wide(&format!(r"SYSTEM\CurrentControlSet\Services\{}\Parameters\Interfaces\{guid}", family.service()));
    let value = wide(value);
    let mut buf = [0u16; 1024];
    let mut len = std::mem::size_of_val(&buf) as u32;
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if r != 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..len as usize / 2]).trim_matches(['\0', ' ']).to_string()
}

fn netsh(args: &[&str]) -> Result<(), String> {
    let o = Command::new("netsh")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("netsh: {e}"))?;
    if o.status.success() {
        Ok(())
    } else {
        Err(format!("netsh: {}", String::from_utf8_lossy(&o.stdout).trim()))
    }
}

fn set_google(family: Family, index: u32) -> Result<(), String> {
    let (f, name, [a, b]) = (family.netsh(), format!("name={index}"), family.servers());
    netsh(&["interface", f, "set", "dnsservers", &name, "source=static", &format!("address={a}"), "validate=no"])?;
    netsh(&["interface", f, "add", "dnsservers", &name, &format!("address={b}"), "index=2", "validate=no"])
}

pub fn flush_cache() {
    let _ = Command::new("ipconfig").arg("/flushdns").creation_flags(CREATE_NO_WINDOW).output();
}

fn load(file: &Path) -> Vec<Entry> {
    std::fs::read_to_string(file).map(|s| parse_entries(&s)).unwrap_or_default()
}

fn save(file: &Path, e: &[Entry]) -> std::io::Result<()> {
    if !e.is_empty() {
        return std::fs::write(file, format_entries(e));
    }
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// `done`: bu çalıştırmada ele alınanlar; kullanıcı sonradan değiştirirse üstüne yazılmaz.
fn apply(file: &Path, done: &mut Vec<Entry>, log: &dyn Fn(String)) {
    let mut changed = false;
    for a in adapters() {
        for (family, index, usable) in [(Family::V4, a.index4, a.use4), (Family::V6, a.index6, a.use6)] {
            let e = Entry { family, guid: a.guid.clone() };
            if !usable || done.contains(&e) {
                continue;
            }
            done.push(e.clone());
            if ["NameServer", "ProfileNameServer"].iter().any(|v| !static_dns(family, &a.guid, v).is_empty()) {
                continue;
            }
            let mut saved = load(file);
            if !saved.contains(&e) {
                saved.push(e);
            }
            // Geri alma kaydı yazılamıyorsa ayara dokunma.
            if let Err(err) = save(file, &saved) {
                log(format!("Google DNS ayarlanmadı, geri alma kaydı yazılamadı: {err}"));
                continue;
            }
            match set_google(family, index) {
                Ok(()) => {
                    changed = true;
                    log(format!("Google DNS ayarlandı: {} ({})", a.name, family.netsh()));
                }
                Err(err) => log(format!("Google DNS ayarlanamadı: {} ({}): {err}", a.name, family.netsh())),
            }
        }
    }
    if changed {
        flush_cache();
    }
}

/// Bizim yazdığımız DNS'leri otomatiğe döndürür. Takılı olmayan bağdaştırıcılar kayıtta kalır.
pub fn restore(file: &Path, log: &dyn Fn(String)) {
    let mut saved = load(file);
    if saved.is_empty() {
        return;
    }
    let list = adapters();
    saved.retain(|e| {
        // Kullanıcı bu arada değiştirdiyse onun ayarı kalır.
        if !is_ours(e.family, &static_dns(e.family, &e.guid, "NameServer")) {
            return false;
        }
        let Some(a) = list.iter().find(|a| a.guid == e.guid) else { return true };
        let index = if e.family == Family::V4 { a.index4 } else { a.index6 };
        match netsh(&["interface", e.family.netsh(), "set", "dnsservers", &format!("name={index}"), "source=dhcp"]) {
            Ok(()) => {
                log(format!("DNS otomatiğe döndürüldü: {} ({})", a.name, e.family.netsh()));
                false
            }
            Err(err) => {
                log(format!("DNS geri alınamadı: {} ({}): {err}", a.name, e.family.netsh()));
                true
            }
        }
    });
    if let Err(e) = save(file, &saved) {
        log(format!("DNS geri alma kaydı güncellenemedi: {e}"));
    }
    flush_cache();
}

/// Yaşadığı sürece Google DNS uygulanır; bırakılınca eski hale döner.
pub struct GoogleDns {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl GoogleDns {
    pub fn start(file: PathBuf, log: impl Fn(String) + Send + 'static) -> Self {
        let (tx, rx) = channel::<()>();
        let thread = std::thread::spawn(move || {
            let mut done = Vec::new();
            loop {
                apply(&file, &mut done, &log);
                if rx.recv_timeout(POLL) != Err(RecvTimeoutError::Timeout) {
                    break;
                }
            }
            restore(&file, &log);
        });
        GoogleDns { stop: Some(tx), thread: Some(thread) }
    }
}

impl Drop for GoogleDns {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_roundtrip_and_skip_garbage() {
        let e = vec![
            Entry { family: Family::V4, guid: "{A}".into() },
            Entry { family: Family::V6, guid: "{B}".into() },
        ];
        assert_eq!(parse_entries(&format_entries(&e)), e);
        assert_eq!(parse_entries("bozuk\n5 {X}\n\n4 {A}\r\n"), e[..1]);
    }

    #[test]
    fn recognizes_only_our_servers() {
        assert!(is_ours(Family::V4, "8.8.8.8,8.8.4.4"));
        assert!(is_ours(Family::V4, "8.8.8.8 8.8.4.4"));
        assert!(is_ours(Family::V4, "8.8.8.8"));
        assert!(!is_ours(Family::V4, ""));
        assert!(!is_ours(Family::V4, "1.1.1.1"));
        assert!(!is_ours(Family::V4, "8.8.8.8,1.1.1.1"));
        assert!(!is_ours(Family::V6, "8.8.8.8,8.8.4.4"));
    }

    #[test]
    fn saving_nothing_removes_the_file() {
        let f = std::env::temp_dir().join(format!("superdpi-test-{}.txt", std::process::id()));
        let e = vec![Entry { family: Family::V4, guid: "{A}".into() }];
        save(&f, &e).unwrap();
        assert_eq!(load(&f), e);
        save(&f, &[]).unwrap();
        assert!(!f.exists());
        save(&f, &[]).unwrap();
    }

    /// Salt okunur: cargo test --lib -- --ignored --nocapture lists_adapters
    #[test]
    #[ignore]
    fn lists_adapters() {
        for a in adapters() {
            println!(
                "{} {} v4={}/{} v6={}/{} dns4={:?}",
                a.guid, a.name, a.index4, a.use4, a.index6, a.use6,
                static_dns(Family::V4, &a.guid, "NameServer")
            );
        }
    }
}
