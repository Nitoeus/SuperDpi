//! Sürüm denetimi: GitHub'daki son sürüme bakar, kullanıcı isterse kurulum dosyasını indirir.
//!
//! GitHub API'si yerine `releases/latest` yönlendirmesi kullanılır: API sınırı IP başınadır ve
//! CGNAT arkasındaki kullanıcılar onu paylaşır.

use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const REPO: &str = "Nitoeus/SuperDpi";
const MAX_SETUP: u64 = 100 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Version(u32, u32, u32);

impl Version {
    /// Yalnızca `1.2.3`; ön sürüm etiketleri güncelleme sayılmaz.
    fn parse(s: &str) -> Option<Version> {
        let mut it = s.split('.').map(|p| p.parse::<u32>().ok());
        let v = Version(it.next()??, it.next()??, it.next()??);
        it.next().is_none().then_some(v)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

fn agent(redirects: u32, timeout: u64) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .https_only(true)
        .redirects(redirects)
        .timeout(Duration::from_secs(timeout))
        .user_agent("superdpi")
        .build()
}

/// Son sürümün etiketi; yayınlanmış sürüm yoksa `None`.
fn latest_tag(repo: &str) -> Result<Option<String>, String> {
    let r = agent(0, 15)
        .get(&format!("https://github.com/{repo}/releases/latest"))
        .call()
        .map_err(|e| e.to_string())?;
    Ok(r.header("location").and_then(|l| l.split_once("/releases/tag/")).map(|(_, t)| t.to_string()))
}

/// Çalışan sürümden yenisi varsa onu döndürür.
pub fn check() -> Result<Option<Version>, String> {
    let current = Version::parse(env!("CARGO_PKG_VERSION"));
    Ok(latest_tag(REPO)?
        .and_then(|t| Version::parse(t.strip_prefix('v').unwrap_or(&t)))
        .filter(|v| Some(*v) > current))
}

fn fetch(url: &str, limit: u64) -> Result<Vec<u8>, String> {
    let r = agent(5, 600).get(url).call().map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    r.into_reader().take(limit + 1).read_to_end(&mut body).map_err(|e| e.to_string())?;
    if body.len() as u64 > limit {
        return Err("dosya beklenenden büyük".into());
    }
    Ok(body)
}

/// `SHA256SUMS.txt` içinde `name` satırı `data` ile eşleşiyor mu?
fn verify(sums: &str, name: &str, data: &[u8]) -> Result<(), String> {
    let want = sums
        .lines()
        .filter_map(|l| l.trim().split_once("  "))
        .find(|(_, n)| *n == name)
        .map(|(h, _)| h)
        .ok_or("SHA256SUMS.txt içinde kurulum dosyası yok")?;
    let got: String = Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
    if got.eq_ignore_ascii_case(want) { Ok(()) } else { Err("SHA256 uyuşmuyor, indirme bozuk".into()) }
}

/// Kurulum dosyasını doğrulayıp `dst` yoluna yazar.
pub fn download(v: Version, dst: &Path) -> Result<PathBuf, String> {
    let base = format!("https://github.com/{REPO}/releases/download/v{v}");
    let name = format!("SuperDpi-{v}-Setup.exe");
    let sums = fetch(&format!("{base}/SHA256SUMS.txt"), 64 * 1024)?;
    let setup = fetch(&format!("{base}/{name}"), MAX_SETUP)?;
    verify(&String::from_utf8_lossy(&sums), &name, &setup)?;
    std::fs::write(dst, setup).map_err(|e| e.to_string())?;
    Ok(dst.to_path_buf())
}

/// Sürüm sayfasını tarayıcıda açar. explorer üzerinden: tarayıcı yönetici yetkisiyle başlamasın.
pub fn open_release_page() {
    let _ = std::process::Command::new("explorer.exe").arg(format!("https://github.com/{REPO}/releases/latest")).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically() {
        let v = |s| Version::parse(s).unwrap();
        assert!(v("0.10.0") > v("0.9.9"));
        assert!(v("1.0.0") > v("0.99.99"));
        assert_eq!(v("0.2.0").to_string(), "0.2.0");
    }

    #[test]
    fn rejects_odd_versions() {
        for s in ["", "1.2", "1.2.3.4", "1.2.3-beta", "1.2.x", "../1.2.3"] {
            assert_eq!(Version::parse(s), None, "{s}");
        }
        assert!(Version::parse(env!("CARGO_PKG_VERSION")).is_some());
    }

    #[test]
    fn verifies_checksum() {
        // "abc" için bilinen SHA-256.
        let h = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let sums = format!("{h}  a.exe\r\n{h}  b.zip\r\n");
        assert!(verify(&sums, "a.exe", b"abc").is_ok());
        assert!(verify(&sums, "a.exe", b"abd").is_err());
        assert!(verify(&sums, "c.exe", b"abc").is_err());
        assert!(verify("", "a.exe", b"abc").is_err());
    }

    #[test]
    #[ignore]
    fn github_live() {
        let tag = latest_tag("sharkdp/bat").unwrap().unwrap();
        assert!(Version::parse(tag.strip_prefix('v').unwrap()).is_some(), "{tag}");
        let url = format!("https://github.com/sharkdp/bat/releases/download/{tag}/bat-{tag}-x86_64-pc-windows-msvc.zip");
        assert!(fetch(&url, MAX_SETUP).unwrap().starts_with(b"PK"));
        assert!(fetch(&url, 1000).is_err());
        println!("{tag}; kendi repomuz: {:?}", check());
    }
}
