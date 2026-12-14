//! TLS ClientHello SNI ayrıştırma ve desync.

use crate::packet::View;
use crate::profile::TlsProfile;

use crate::packet::{corrupt_l4_checksum, payload, set_tcp_seq, set_ttl, tcp_seq, with_payload};
use crate::profile::FakeMode;

fn u16_at(b: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize)
}

/// ClientHello'dan SNI'yi okur: (ad, adın `payload` içindeki ofseti).
///
/// Kayıt birden fazla TCP segmentine yayılabilir (ör. post-quantum key share);
/// bu yüzden yalnızca eldeki baytlar taranır, eksik kayıt tek başına hata değildir.
pub fn parse_sni(payload: &[u8]) -> Option<(String, usize)> {
    // TLS kaydı: tip 0x16, sürüm 0x03xx; el sıkışma tipi 1 (ClientHello)
    if *payload.first()? != 0x16 || *payload.get(1)? != 0x03 || *payload.get(5)? != 0x01 {
        return None;
    }
    let mut i = 9 + 2 + 32; // kayıt(5) + hs başlığı(4) + sürüm(2) + random(32)
    i += 1 + *payload.get(i)? as usize; // session id
    i += 2 + u16_at(payload, i)?; // cipher suites
    i += 1 + *payload.get(i)? as usize; // compression
    let ext_len = u16_at(payload, i)?;
    i += 2;
    let ext_end = (i + ext_len).min(payload.len());
    while i + 4 <= ext_end {
        let ty = u16_at(payload, i)?;
        let len = u16_at(payload, i + 2)?;
        let data = i + 4;
        if ty == 0 {
            // server_name_list: liste uzunluğu(2), tip(1), ad uzunluğu(2), ad
            if *payload.get(data + 2)? != 0 {
                return None;
            }
            let n = u16_at(payload, data + 3)?;
            let off = data + 5;
            let name = payload.get(off..off + n)?;
            if n == 0 || n + 5 > len {
                return None;
            }
            let name = std::str::from_utf8(name).ok()?;
            return Some((name.to_string(), off));
        }
        i = data + len;
    }
    None
}

fn build_client_hello(sni: &str) -> Vec<u8> {
    let n = sni.len() as u16;
    let mut ext = Vec::new();
    // server_name
    ext.extend_from_slice(&[0x00, 0x00]);
    ext.extend_from_slice(&(n + 5).to_be_bytes());
    ext.extend_from_slice(&(n + 3).to_be_bytes());
    ext.push(0);
    ext.extend_from_slice(&n.to_be_bytes());
    ext.extend_from_slice(sni.as_bytes());
    // extended_master_secret, renegotiation_info, supported_groups, ec_point_formats
    ext.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    ext.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);
    ext.extend_from_slice(&[0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);
    ext.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // ALPN h2, http/1.1
    ext.extend_from_slice(&[0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08]);
    ext.extend_from_slice(b"http/1.1");
    // supported_versions: TLS 1.3, 1.2
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // key_share: x25519, sabit 32 bayt
    ext.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    ext.extend_from_slice(&[0x5c; 32]);

    let mut hs = vec![0x03, 0x03];
    hs.extend_from_slice(&[0x3a; 32]); // random
    hs.push(32);
    hs.extend_from_slice(&[0x77; 32]); // session id
    let ciphers: [u16; 8] = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9];
    hs.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        hs.extend_from_slice(&c.to_be_bytes());
    }
    hs.extend_from_slice(&[0x01, 0x00]);
    hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    hs.extend_from_slice(&ext);

    let mut out = vec![0x16, 0x03, 0x01];
    out.extend_from_slice(&((hs.len() + 4) as u16).to_be_bytes());
    out.extend_from_slice(&[0x01, 0, (hs.len() >> 8) as u8, hs.len() as u8]);
    out.extend_from_slice(&hs);
    out
}

/// DPI'yı yanıltmak için gönderilen sahte ClientHello (SNI www.google.com).
pub fn fake_client_hello() -> Vec<u8> {
    build_client_hello("www.google.com")
}

/// Orijinal ClientHello paketinin yerine gönderilecek paketler (gönderim sırasıyla).
/// TLS kaydının toplam boyutu (5 bayt başlık dahil).
pub fn record_len(payload: &[u8]) -> Option<usize> {
    if *payload.first()? != 0x16 {
        return None;
    }
    Some(5 + u16_at(payload, 3)?)
}

/// TLS tutamacı filtresi: tüm ClientHello'lar + bilinen Discord IP'lerine giden TCP 443 verisi
/// (birden fazla segmente yayılan ClientHello'nun devamını yakalamak için).
pub fn tls_filter(ips: &[std::net::IpAddr]) -> String {
    let mut f = String::from(
        "outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0 and ((tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x01)",
    );
    for ip in ips {
        match ip {
            std::net::IpAddr::V4(a) => f.push_str(&format!(" or ip.DstAddr == {a}")),
            std::net::IpAddr::V6(a) => f.push_str(&format!(" or ipv6.DstAddr == {a}")),
        }
    }
    f.push(')');
    f
}

/// `mss`: tek segmentin en büyük yük boyutu (birleştirilmiş ClientHello'lar için).
pub fn desync(pkt: &[u8], v: &View, sni_off: usize, sni_len: usize, p: &TlsProfile, mss: usize) -> Vec<Vec<u8>> {
    let data = payload(pkt, v);
    let mut out = Vec::new();

    if let (Some(mode), true) = (p.fake, p.fake_count > 0) {
        let mut fake = with_payload(pkt, v, &fake_client_hello(), 0);
        match mode {
            FakeMode::Ttl(t) => set_ttl(&mut fake, t),
            FakeMode::BadChecksum => corrupt_l4_checksum(&mut fake),
            FakeMode::BadSeq => {
                let seq = tcp_seq(&fake, v).wrapping_sub(10000);
                set_tcp_seq(&mut fake, v, seq);
            }
        }
        for _ in 0..p.fake_count {
            out.push(fake.clone());
        }
    }

    // Segment sınırları: baştaki 1 baytlık parçalar + SNI ortası; sonra her parça en fazla `mss`.
    let mut cuts: Vec<usize> = (1..=(p.head_split as usize).min(data.len().saturating_sub(1))).collect();
    let k = sni_off + sni_len / 2;
    if p.split_at_sni && k > 0 && k < data.len() {
        cuts.push(k);
    }
    cuts.sort_unstable();
    cuts.dedup();
    if cuts.is_empty() && data.len() <= mss {
        out.push(pkt.to_vec());
        return out;
    }
    let mut bounds = vec![0];
    bounds.extend(cuts);
    bounds.push(data.len());
    let pieces: Vec<(usize, usize)> = bounds.windows(2).map(|w| (w[0], w[1])).collect();
    let mut segs = Vec::new();
    for (start, end) in pieces {
        let mut s = start;
        while s < end {
            let e = s.saturating_add(mss.max(1)).min(end);
            segs.push(with_payload(pkt, v, &data[s..e], s as u32));
            s = e;
        }
    }
    if p.disorder {
        segs.reverse();
    }
    out.extend(segs);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::testutil::{checksums_valid, ipv4_tcp};
    use crate::packet::{fix_checksums, parse, payload, tcp_seq};
    use crate::profile::FakeMode;
    use std::net::Ipv4Addr;

    fn client_hello_opts(sni: Option<&str>) -> Vec<u8> {
        let mut ext = vec![0x00, 0x17, 0x00, 0x00]; // extended_master_secret
        if let Some(s) = sni {
            let n = s.len() as u16;
            ext.extend_from_slice(&[0x00, 0x00]);
            ext.extend_from_slice(&(n + 5).to_be_bytes());
            ext.extend_from_slice(&(n + 3).to_be_bytes());
            ext.push(0);
            ext.extend_from_slice(&n.to_be_bytes());
            ext.extend_from_slice(s.as_bytes());
        }
        let mut hs = vec![0x03, 0x03];
        hs.extend_from_slice(&[0xAB; 32]);
        hs.push(0); // session id
        hs.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        hs.extend_from_slice(&[0x01, 0x00]);
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ext);
        let mut h = vec![0x01, 0, (hs.len() >> 8) as u8, hs.len() as u8];
        h.extend_from_slice(&hs);
        let mut r = vec![0x16, 0x03, 0x01];
        r.extend_from_slice(&(h.len() as u16).to_be_bytes());
        r.extend_from_slice(&h);
        r
    }
    fn client_hello(sni: &str) -> Vec<u8> {
        client_hello_opts(Some(sni))
    }

    fn pkt() -> (Vec<u8>, usize, usize) {
        let ch = client_hello("gateway.discord.gg");
        let (_, off) = parse_sni(&ch).unwrap();
        let mut p = ipv4_tcp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(162, 159, 135, 232), 50000, 443, 1_000_000, &ch);
        fix_checksums(&mut p);
        (p, off, 18)
    }

    const SPLIT: TlsProfile = TlsProfile { head_split: 0, split_at_sni: true, disorder: false, fake: None, fake_count: 0 };

    #[test]
    fn parses_sni() {
        let ch = client_hello("discord.com");
        let (name, off) = parse_sni(&ch).unwrap();
        assert_eq!(name, "discord.com");
        assert_eq!(&ch[off..off + 11], b"discord.com");
    }

    #[test]
    fn truncated_returns_none() {
        let ch = client_hello("discord.com");
        for n in 0..ch.len() {
            assert!(parse_sni(&ch[..n]).is_none(), "prefix {n}");
        }
    }

    #[test]
    fn garbage_never_panics() {
        let mut ch = client_hello("discord.com");
        for i in 0..ch.len() {
            let old = ch[i];
            for b in [0x00, 0xFF, 0x7F] {
                ch[i] = b;
                let _ = parse_sni(&ch);
            }
            ch[i] = old;
        }
    }

    #[test]
    fn no_sni_returns_none() {
        assert!(parse_sni(&client_hello_opts(None)).is_none());
    }

    #[test]
    fn fake_has_google_sni() {
        assert_eq!(parse_sni(&fake_client_hello()).unwrap().0, "www.google.com");
    }

    #[test]
    fn split_at_sni_reassembles() {
        let (p, off, len) = pkt();
        let v = parse(&p).unwrap();
        let out = desync(&p, &v, off, len, &SPLIT, 4000);
        assert_eq!(out.len(), 2);
        let (a, b) = (&out[0], &out[1]);
        let (av, bv) = (parse(a).unwrap(), parse(b).unwrap());
        let mut joined = payload(a, &av).to_vec();
        joined.extend_from_slice(payload(b, &bv));
        assert_eq!(joined, payload(&p, &v));
        assert_eq!(payload(a, &av).len(), off + len / 2);
        assert_eq!(tcp_seq(a, &av), 1_000_000);
        assert_eq!(tcp_seq(b, &bv), 1_000_000 + payload(a, &av).len() as u32);
        assert!(checksums_valid(a) && checksums_valid(b));
    }

    #[test]
    fn disorder_reverses() {
        let (p, off, len) = pkt();
        let v = parse(&p).unwrap();
        let normal = desync(&p, &v, off, len, &SPLIT, 4000);
        let rev = desync(&p, &v, off, len, &TlsProfile { disorder: true, ..SPLIT }, 4000);
        assert_eq!(rev, vec![normal[1].clone(), normal[0].clone()]);
    }

    fn sni_of(pk: &[u8]) -> String {
        let v = parse(pk).unwrap();
        parse_sni(payload(pk, &v)).unwrap().0
    }

    #[test]
    fn fake_ttl_precedes_real() {
        let (p, off, len) = pkt();
        let v = parse(&p).unwrap();
        let out = desync(&p, &v, off, len, &TlsProfile { fake: Some(FakeMode::Ttl(3)), fake_count: 2, ..SPLIT }, 4000);
        assert_eq!(out.len(), 4);
        for f in &out[..2] {
            assert_eq!(f[8], 3);
            assert_eq!(sni_of(f), "www.google.com");
            assert!(checksums_valid(f));
        }
        for r in &out[2..] {
            assert_eq!(r[8], p[8]);
        }
    }

    #[test]
    fn fake_bad_checksum() {
        let (p, off, len) = pkt();
        let v = parse(&p).unwrap();
        let out = desync(&p, &v, off, len, &TlsProfile { fake: Some(FakeMode::BadChecksum), fake_count: 1, ..SPLIT }, 4000);
        assert_eq!(out.len(), 3);
        assert!(!checksums_valid(&out[0]));
        assert!(checksums_valid(&out[1]) && checksums_valid(&out[2]));
    }

    #[test]
    fn fake_bad_seq() {
        let (p, off, len) = pkt();
        let v = parse(&p).unwrap();
        let out = desync(&p, &v, off, len, &TlsProfile { fake: Some(FakeMode::BadSeq), fake_count: 1, ..SPLIT }, 4000);
        let fv = parse(&out[0]).unwrap();
        assert_eq!(tcp_seq(&out[0], &fv), 1_000_000u32.wrapping_sub(10000));
        assert!(checksums_valid(&out[0]));
    }

    #[test]
    fn record_len_reads_header() {
        let ch = client_hello("discord.com");
        assert_eq!(record_len(&ch), Some(ch.len()));
        assert_eq!(record_len(&ch[..4]), None);
        assert_eq!(record_len(&[0x17, 3, 3, 0, 10]), None);
    }

    #[test]
    fn filter_lists_ips() {
        let base = "outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0 and ((tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x01)";
        assert_eq!(tls_filter(&[]), format!("{base})"));
        let ips = ["162.159.135.232".parse().unwrap(), "2606:4700::6810:1".parse().unwrap()];
        assert_eq!(
            tls_filter(&ips),
            format!("{base} or ip.DstAddr == 162.159.135.232 or ipv6.DstAddr == 2606:4700::6810:1)")
        );
    }

    #[test]
    fn split_respects_mss() {
        let (p, off, len) = pkt();
        let v = parse(&p).unwrap();
        let total = payload(&p, &v).len();
        let out = desync(&p, &v, off, len, &SPLIT, 50);
        let mut joined = Vec::new();
        let mut seq = 1_000_000u32;
        for o in &out {
            let ov = parse(o).unwrap();
            assert!(payload(o, &ov).len() <= 50);
            assert_eq!(tcp_seq(o, &ov), seq);
            seq += payload(o, &ov).len() as u32;
            joined.extend_from_slice(payload(o, &ov));
        }
        assert_eq!(joined.len(), total);
        assert_eq!(joined, payload(&p, &v));
        // bölme noktası SNI ortasında bir segment sınırı olmalı
        let mut acc = 0;
        let mut boundaries = vec![];
        for o in &out { acc += payload(o, &parse(o).unwrap()).len(); boundaries.push(acc); }
        assert!(boundaries.contains(&(off + len / 2)));
    }

    #[test]
    fn head_split_one_byte_segments() {
        let (p, off, len) = pkt();
        let v = parse(&p).unwrap();
        let out = desync(&p, &v, off, len, &TlsProfile { head_split: 40, ..SPLIT }, 4000);
        // 40 adet 1 baytlık + [40, SNI ortası) + [SNI ortası, son)
        assert_eq!(out.len(), 42);
        let mut seq = 1_000_000u32;
        let mut joined = Vec::new();
        for (i, o) in out.iter().enumerate() {
            let ov = parse(o).unwrap();
            let pl = payload(o, &ov);
            if i < 40 {
                assert_eq!(pl.len(), 1);
            }
            assert_eq!(tcp_seq(o, &ov), seq);
            assert!(checksums_valid(o));
            seq += pl.len() as u32;
            joined.extend_from_slice(pl);
        }
        assert_eq!(joined, payload(&p, &v));
        let last = &out[41];
        assert_eq!(payload(last, &parse(last).unwrap()).len(), payload(&p, &v).len() - (off + len / 2));
    }

    #[test]
    fn head_split_capped_by_payload() {
        let (p, off, len) = pkt();
        let v = parse(&p).unwrap();
        let total = payload(&p, &v).len();
        let out = desync(&p, &v, off, len, &TlsProfile { head_split: 60000, split_at_sni: false, ..SPLIT }, 4000);
        assert_eq!(out.len(), total);
    }

    #[test]
    fn unlimited_mss_terminates() {
        // Tek paket yolu mss = usize::MAX ile çağırır; taşma sonsuz döngüye sokmamalı.
        let (p, off, len) = pkt();
        let v = parse(&p).unwrap();
        let a = desync(&p, &v, off, len, &TlsProfile { head_split: 40, ..SPLIT }, usize::MAX);
        let b = desync(&p, &v, off, len, &TlsProfile { head_split: 40, ..SPLIT }, 4000);
        assert_eq!(a, b);
        assert_eq!(desync(&p, &v, off, len, &SPLIT, usize::MAX).len(), 2);
    }

    #[test]
    fn no_split_no_fake_is_identity() {
        let (p, off, len) = pkt();
        let v = parse(&p).unwrap();
        let none = TlsProfile { head_split: 0, split_at_sni: false, disorder: false, fake: None, fake_count: 0 };
        assert_eq!(desync(&p, &v, off, len, &none, 4000), vec![p.clone()]);
    }
}
