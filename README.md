<div align="center">
  <h1>SuperDpi</h1>
  <p>Türkiye'de Discord'a tek tıkla erişim — internetinin geri kalanına dokunmadan (Windows, WinDivert).</p>
  <p>
    <a href="https://github.com/Nitoeus/SuperDpi/releases/latest"><strong>Releases</strong></a> ·
    <a href="LICENSE">GPL-3.0 License</a>
  </p>
</div>

VPN değildir; yalnızca Discord alan adlarının DNS sorgularını DoH (`1.1.1.1` / `8.8.8.8`) üzerinden çözer ve TLS `ClientHello` paketlerini bölerek DPI engelini aşar. Sistem DNS'ine, `hosts` dosyasına veya diğer internet trafiğine dokunmaz.

## Özellikler

- **Yalnızca Discord:** Yazı, medya (CDN) ve sesli kanallar çalışır; oyunlar ve tarayıcı etkilenmez.
- **Düşük Gecikme:** Trafik dış sunucuya yönlendirilmez, doğrudan Discord'a gider.
- **Tek Tık &amp; Otomatik Test:** Başlangıçta otomatik bağlanır, canlı sayaçlar ve bağlantı testi sunar.
- **İz Bırakmaz &amp; Taşınabilir:** Kurulum gerektirmez; kapatıldığında tüm ağ akışı eski haline döner.

## Kullanım

1. [Releases](https://github.com/Nitoeus/SuperDpi/releases/latest) sayfasından `SuperDpi-*-win64.zip` dosyasını indirip klasöre çıkarın.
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

## Lisans

[GNU GPL v3.0](LICENSE) — © 2026 Nitoeus. WinDivert ayrı lisans altındadır (`vendor/WinDivert/LICENSE`).
