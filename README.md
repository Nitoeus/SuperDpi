<div align="center">
  <h1>SuperDpi</h1>
  <p>Türkiye'de Discord'a tek tıkla erişim — internetinin geri kalanına dokunmadan (Windows, WinDivert).</p>
  <p>
    <a href="https://github.com/Nitoeus/SuperDpi/releases/latest"><strong>Releases</strong></a> ·
    <a href="LICENSE">GPL-3.0 License</a>
  </p>
</div>

VPN değildir; yalnızca Discord alan adlarının DNS sorgularını DoH (`1.1.1.1` / `8.8.8.8`) üzerinden çözer ve TLS `ClientHello` paketlerini bölerek DPI engelini aşar. `hosts` dosyasına veya diğer internet trafiğine dokunmaz. İsteğe bağlı **Google DNS kullan** seçeneği (varsayılan açık) çalışırken sistem DNS'ini değiştirir, durdurunca geri alır.

## Özellikler

- **Yalnızca Discord:** Yazı, medya (CDN) ve sesli kanallar çalışır; oyunlar ve tarayıcı etkilenmez.
- **Düşük Gecikme:** Trafik dış sunucuya yönlendirilmez, doğrudan Discord'a gider.
- **Tek Tık &amp; Otomatik Test:** Başlangıçta otomatik bağlanır, canlı sayaçlar ve bağlantı testi sunar.
- **Google DNS:** Modem/ISS DNS'i takıldığında diğer sitelerin açılmamasını önler. DNS'i otomatik olan ağlara `8.8.8.8` / `8.8.4.4` yazar; elle girilmiş DNS'e dokunmaz. Şirket/okul ağında yerel adlar açılmazsa kapatın.
- **Tepside Çalışır:** Pencere kapatılınca veya küçültülünce tepside çalışmaya devam eder. Çıkmak için tepsi simgesine sağ tıklayıp **Çıkış** seçin. Simge görünmüyorsa saatin yanındaki `^` menüsüne bakın; görev çubuğuna sürükleyerek sabitleyebilirsiniz.
- **Windows ile Başlat:** İsteğe bağlıdır; oturum açılınca tepside başlar (zamanlanmış görev kullanır, UAC sormaz).
- **Güncelleme:** Açılışta ve günde bir GitHub'daki son sürüme bakar; yenisi varsa **Güncelle** düğmesi gösterir. Siz basmadan bir şey indirmez veya kurmaz.
- **İz Bırakmaz &amp; Taşınabilir:** Kurulum gerektirmez; **Çıkış** ile kapatıldığında tüm ağ akışı eski haline döner. Bilgisayar uygulama açıkken kapanırsa Google DNS, uygulama bir kez daha açılıp kapatılana kadar kalır. Klasörü silmeden önce **Windows ile başlat** seçeneğini kapatın.

## Kullanım

1. [Releases](https://github.com/Nitoeus/SuperDpi/releases/latest) sayfasından `SuperDpi-*-Setup.exe` dosyasını indirip kurun. Kurulumsuz kullanım için `SuperDpi-*-Portable.zip` dosyasını bir klasöre çıkarın.
2. Discord'u sistem tepsisinden tamamen kapatın.
3. `superdpi.exe` dosyasını yönetici olarak çalıştırın (`WinDivert.dll` ve `WinDivert64.sys` aynı klasörde olmalı).
4. **Çalışıyor** durumunu görünce Discord'u açın.

### Profiller

| # | Profil | Açıklama |
| --- | --- | --- |
| 1 | `multisplit` | İlk 40 bayt 1'er baytlık segment + SNI ortasından bölme (**önerilen**) |
| 2 | `multisplit-64` | 64 segmentli bölme |
| 3 | `multisplit+fake-ttl` | Profil 1 + sahte `ClientHello` paketi |
| 4 | `split+fake-ttl` | Tek noktadan bölme + sahte paket |

## Derleme

```powershell
cargo test --lib
cargo build --release
powershell -ExecutionPolicy Bypass -File scripts/package.ps1
```

Paketler `releases/` klasörüne yazılır. Kurulum dosyası için [Inno Setup 6](https://jrsoftware.org/isinfo.php) gerekir.

## Lisans

[GNU GPL v3.0](LICENSE) — © 2026 Nitoeus. WinDivert ayrı lisans altındadır (`vendor/WinDivert/LICENSE`).
