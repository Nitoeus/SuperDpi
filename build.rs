use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=vendor");
    println!("cargo:rerun-if-env-changed=SUPERDPI_NO_ADMIN");
    println!("cargo:rerun-if-changed=assets/icon.ico");
    if std::env::var("CARGO_CFG_WINDOWS").is_ok() {
        // Açıklama, Windows bildirimlerinde ve Görev Yöneticisi'nde uygulama adı olarak görünür.
        winresource::WindowsResource::new()
            .set_icon("assets/icon.ico")
            .set("FileDescription", "SuperDpi")
            .set("ProductName", "SuperDpi")
            .compile()
            .expect("simge gömülemedi");
    }
    // SUPERDPI_NO_ADMIN: arayüzü yönetici olmadan denemek için (motor başlamaz).
    if std::env::var("CARGO_CFG_WINDOWS").is_ok() && std::env::var("SUPERDPI_NO_ADMIN").is_err() {
        use embed_manifest::manifest::ExecutionLevel;
        embed_manifest::embed_manifest(
            embed_manifest::new_manifest("SuperDpi").requested_execution_level(ExecutionLevel::RequireAdministrator),
        )
        .expect("manifest gömülemedi");
    }
    // WinDivert dosyalarını exe'nin yanına kopyala (target/<profil>/).
    // OUT_DIR düzeni cargo sürümüne göre değişir; hedef klasörü doğrudan kur.
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let base = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(|| manifest.join("target"));
    let target_dir = base.join(std::env::var("PROFILE").unwrap());
    std::fs::create_dir_all(&target_dir).expect("hedef klasör oluşturulamadı");
    // --target ile derlemede çıktı target/<üçlü>/<profil> altındadır.
    let triple_dir = base.join(std::env::var("TARGET").unwrap()).join(std::env::var("PROFILE").unwrap());
    let mut dirs = vec![target_dir];
    if triple_dir.exists() {
        dirs.push(triple_dir);
    }
    for f in ["WinDivert.dll", "WinDivert64.sys"] {
        let src = PathBuf::from("vendor/WinDivert/x64").join(f);
        if src.exists() {
            for d in &dirs {
                let dst = d.join(f);
                // Aynı dosya zaten varsa dokunma (yüklü sürücü .sys dosyasını kilitler).
                if std::fs::read(&dst).ok() == std::fs::read(&src).ok() {
                    continue;
                }
                if let Err(e) = std::fs::copy(&src, &dst) {
                    println!("cargo:warning={} kopyalanamadı: {e}", dst.display());
                }
            }
        } else {
            println!("cargo:warning={} bulunamadı; vendor/WinDivert/x64 içine koyun", src.display());
        }
    }
}
