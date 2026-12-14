//! IPv4/IPv6 + TCP/UDP paket ayrıştırma, yeniden oluşturma ve checksum.

use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct View {
    pub ipv6: bool,
    pub ip_hdr_len: usize,
    pub proto: Proto,
    pub l4_hdr_len: usize,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
}

pub fn parse(buf: &[u8]) -> Option<View> {
    let ver = buf.first()? >> 4;
    let (ipv6, ip_hdr_len, proto_num, src, dst, total) = match ver {
        4 => {
            let ihl = ((buf[0] & 0x0F) as usize) * 4;
            if ihl < 20 || buf.len() < ihl {
                return None;
            }
            let total = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            let s: [u8; 4] = buf[12..16].try_into().ok()?;
            let d: [u8; 4] = buf[16..20].try_into().ok()?;
            (false, ihl, buf[9], IpAddr::from(s), IpAddr::from(d), total)
        }
        6 => {
            if buf.len() < 40 {
                return None;
            }
            let total = 40 + u16::from_be_bytes([buf[4], buf[5]]) as usize;
            let s: [u8; 16] = buf[8..24].try_into().ok()?;
            let d: [u8; 16] = buf[24..40].try_into().ok()?;
            (true, 40, buf[6], IpAddr::from(s), IpAddr::from(d), total)
        }
        _ => return None,
    };
    if total != buf.len() {
        return None;
    }
    let l4 = &buf[ip_hdr_len..];
    let (proto, l4_hdr_len) = match proto_num {
        6 => {
            if l4.len() < 20 {
                return None;
            }
            let off = ((l4[12] >> 4) as usize) * 4;
            if off < 20 || l4.len() < off {
                return None;
            }
            (Proto::Tcp, off)
        }
        17 => {
            if l4.len() < 8 {
                return None;
            }
            (Proto::Udp, 8)
        }
        _ => return None,
    };
    Some(View {
        ipv6,
        ip_hdr_len,
        proto,
        l4_hdr_len,
        src,
        dst,
        src_port: u16::from_be_bytes([l4[0], l4[1]]),
        dst_port: u16::from_be_bytes([l4[2], l4[3]]),
    })
}

pub fn payload<'a>(buf: &'a [u8], v: &View) -> &'a [u8] {
    &buf[v.ip_hdr_len + v.l4_hdr_len..]
}

/// Başlıkları kopyalar, yükü değiştirir, uzunlukları ve checksum'ları düzeltir.
pub fn with_payload(orig: &[u8], v: &View, payload: &[u8], seq_delta: u32) -> Vec<u8> {
    let hdrs = v.ip_hdr_len + v.l4_hdr_len;
    let mut p = Vec::with_capacity(hdrs + payload.len());
    p.extend_from_slice(&orig[..hdrs]);
    p.extend_from_slice(payload);
    set_lengths(&mut p, v);
    if v.proto == Proto::Tcp && seq_delta != 0 {
        let seq = tcp_seq(&p, v).wrapping_add(seq_delta);
        let o = v.ip_hdr_len + 4;
        p[o..o + 4].copy_from_slice(&seq.to_be_bytes());
    }
    fix_checksums(&mut p);
    p
}

fn set_lengths(p: &mut [u8], v: &View) {
    let len = p.len();
    if v.ipv6 {
        p[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
    } else {
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    }
    if v.proto == Proto::Udp {
        let o = v.ip_hdr_len + 4;
        p[o..o + 2].copy_from_slice(&((len - v.ip_hdr_len) as u16).to_be_bytes());
    }
}

fn sum16(data: &[u8], mut acc: u32) -> u32 {
    let mut it = data.chunks_exact(2);
    for c in &mut it {
        acc += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [b] = it.remainder() {
        acc += (*b as u32) << 8;
    }
    acc
}

fn finish(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    !(acc as u16)
}

/// L4 checksum alanının paket içindeki ofseti.
fn l4_csum_off(v: &View) -> usize {
    v.ip_hdr_len + if v.proto == Proto::Tcp { 16 } else { 6 }
}

fn l4_checksum(p: &[u8], v: &View) -> u16 {
    let l4 = &p[v.ip_hdr_len..];
    let proto = if v.proto == Proto::Tcp { 6u32 } else { 17 };
    let mut acc = if v.ipv6 { sum16(&p[8..40], 0) } else { sum16(&p[12..20], 0) };
    acc += proto + l4.len() as u32;
    let c = finish(sum16(l4, acc));
    if v.proto == Proto::Udp && c == 0 { 0xFFFF } else { c }
}

/// IPv4 başlık ve TCP/UDP checksum'larını yeniden hesaplar. Ayrıştırılamayan pakete dokunmaz.
pub fn fix_checksums(buf: &mut [u8]) {
    let Some(v) = parse(buf) else { return };
    if !v.ipv6 {
        buf[10] = 0;
        buf[11] = 0;
        let c = finish(sum16(&buf[..v.ip_hdr_len], 0));
        buf[10..12].copy_from_slice(&c.to_be_bytes());
    }
    let o = l4_csum_off(&v);
    buf[o] = 0;
    buf[o + 1] = 0;
    let c = l4_checksum(buf, &v);
    buf[o..o + 2].copy_from_slice(&c.to_be_bytes());
}

pub fn set_ttl(buf: &mut [u8], ttl: u8) {
    match buf.first().map(|b| b >> 4) {
        Some(4) => {
            buf[8] = ttl;
            let ihl = ((buf[0] & 0x0F) as usize) * 4;
            buf[10] = 0;
            buf[11] = 0;
            let c = finish(sum16(&buf[..ihl], 0));
            buf[10..12].copy_from_slice(&c.to_be_bytes());
        }
        Some(6) => buf[7] = ttl,
        _ => {}
    }
}

/// L4 checksum'ı kasıtlı bozar (sunucu paketi atar, DPI görür).
pub fn corrupt_l4_checksum(buf: &mut [u8]) {
    let Some(v) = parse(buf) else { return };
    let o = l4_csum_off(&v);
    let c = u16::from_be_bytes([buf[o], buf[o + 1]]);
    let bad = c ^ 0x5A5A;
    buf[o..o + 2].copy_from_slice(&bad.to_be_bytes());
}

pub fn tcp_seq(buf: &[u8], v: &View) -> u32 {
    let o = v.ip_hdr_len + 4;
    u32::from_be_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]])
}

/// TCP bayrak baytı (FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10).
pub fn tcp_flags(buf: &[u8], v: &View) -> u8 {
    buf[v.ip_hdr_len + 13]
}

pub fn set_tcp_seq(buf: &mut [u8], v: &View, seq: u32) {
    let o = v.ip_hdr_len + 4;
    buf[o..o + 4].copy_from_slice(&seq.to_be_bytes());
    fix_checksums(buf);
}

/// Bir UDP sorgusuna, kaynak/hedefi ters çevrilmiş cevap paketi üretir.
pub fn udp_reply(query: &[u8], v: &View, payload: &[u8]) -> Vec<u8> {
    let mut p = with_payload(query, v, payload, 0);
    if v.ipv6 {
        let (s, d) = (p[8..24].to_vec(), p[24..40].to_vec());
        p[8..24].copy_from_slice(&d);
        p[24..40].copy_from_slice(&s);
        p[7] = 64;
    } else {
        let (s, d) = (p[12..16].to_vec(), p[16..20].to_vec());
        p[12..16].copy_from_slice(&d);
        p[16..20].copy_from_slice(&s);
        p[8] = 64;
    }
    let o = v.ip_hdr_len;
    p[o..o + 2].copy_from_slice(&v.dst_port.to_be_bytes());
    p[o + 2..o + 4].copy_from_slice(&v.src_port.to_be_bytes());
    fix_checksums(&mut p);
    p
}

#[cfg(test)]
pub(crate) mod testutil {
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Checksum alanları sıfır olan IPv4/TCP paketi.
    pub fn ipv4_tcp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        p[6] = 0x40;
        p[8] = 128;
        p[9] = 6;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let t = &mut p[20..];
        t[0..2].copy_from_slice(&sport.to_be_bytes());
        t[2..4].copy_from_slice(&dport.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[8..12].copy_from_slice(&7u32.to_be_bytes());
        t[12] = 5 << 4;
        t[13] = 0x18; // PSH|ACK
        t[14..16].copy_from_slice(&64240u16.to_be_bytes());
        t[20..].copy_from_slice(payload);
        p
    }

    pub fn ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 128;
        p[9] = 17;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let u = &mut p[20..];
        u[0..2].copy_from_slice(&sport.to_be_bytes());
        u[2..4].copy_from_slice(&dport.to_be_bytes());
        u[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        u[8..].copy_from_slice(payload);
        p
    }

    pub fn ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let l4 = 8 + payload.len();
        let mut p = vec![0u8; 40 + l4];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(l4 as u16).to_be_bytes());
        p[6] = 17;
        p[7] = 128;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        let u = &mut p[40..];
        u[0..2].copy_from_slice(&sport.to_be_bytes());
        u[2..4].copy_from_slice(&dport.to_be_bytes());
        u[4..6].copy_from_slice(&(l4 as u16).to_be_bytes());
        u[8..].copy_from_slice(payload);
        p
    }

    fn sum16(data: &[u8], mut acc: u32) -> u32 {
        for c in data.chunks(2) {
            let w = if c.len() == 2 { u16::from_be_bytes([c[0], c[1]]) } else { (c[0] as u16) << 8 };
            acc += w as u32;
        }
        acc
    }
    fn fold(mut acc: u32) -> u16 {
        while acc >> 16 != 0 { acc = (acc & 0xFFFF) + (acc >> 16); }
        acc as u16
    }

    /// Bağımsız doğrulama: IP (v4) ve L4 checksum'ları geçerli mi?
    pub fn checksums_valid(p: &[u8]) -> bool {
        let (ihl, proto, pseudo) = if p[0] >> 4 == 4 {
            let ihl = ((p[0] & 0x0F) as usize) * 4;
            if fold(sum16(&p[..ihl], 0)) != 0xFFFF { return false; }
            let l4len = p.len() - ihl;
            let mut ps = Vec::new();
            ps.extend_from_slice(&p[12..20]);
            ps.extend_from_slice(&[0, p[9]]);
            ps.extend_from_slice(&(l4len as u16).to_be_bytes());
            (ihl, p[9], ps)
        } else {
            let l4len = p.len() - 40;
            let mut ps = Vec::new();
            ps.extend_from_slice(&p[8..40]);
            ps.extend_from_slice(&(l4len as u32).to_be_bytes());
            ps.extend_from_slice(&[0, 0, 0, p[6]]);
            (40, p[6], ps)
        };
        let _ = proto;
        fold(sum16(&p[ihl..], sum16(&pseudo, 0))) == 0xFFFF
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const A: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
    const B: Ipv4Addr = Ipv4Addr::new(162, 159, 128, 233);

    #[test]
    fn parse_ipv4_tcp() {
        let p = ipv4_tcp(A, B, 50123, 443, 1000, b"hello");
        let v = parse(&p).unwrap();
        assert!(!v.ipv6);
        assert_eq!(v.ip_hdr_len, 20);
        assert_eq!(v.l4_hdr_len, 20);
        assert_eq!(v.proto, Proto::Tcp);
        assert_eq!(v.src, IpAddr::V4(A));
        assert_eq!(v.dst, IpAddr::V4(B));
        assert_eq!((v.src_port, v.dst_port), (50123, 443));
        assert_eq!(payload(&p, &v), b"hello");
    }

    #[test]
    fn parse_ipv6_udp() {
        let s: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let d: Ipv6Addr = "2606:4700::1".parse().unwrap();
        let p = ipv6_udp(s, d, 5353, 53, b"q");
        let v = parse(&p).unwrap();
        assert!(v.ipv6);
        assert_eq!(v.ip_hdr_len, 40);
        assert_eq!(v.l4_hdr_len, 8);
        assert_eq!(v.proto, Proto::Udp);
        assert_eq!(v.src, IpAddr::V6(s));
        assert_eq!(v.dst, IpAddr::V6(d));
        assert_eq!(payload(&p, &v), b"q");
    }

    #[test]
    fn parse_rejects_garbage() {
        assert!(parse(&[]).is_none());
        assert!(parse(&[0x45; 10]).is_none());
        let mut p = ipv6_udp("::1".parse().unwrap(), "::2".parse().unwrap(), 1, 2, b"x");
        p[6] = 0; // hop-by-hop
        assert!(parse(&p).is_none());
        let mut p = ipv4_tcp(A, B, 1, 2, 0, b"");
        p[9] = 1; // ICMP
        assert!(parse(&p).is_none());
        let p = ipv4_tcp(A, B, 1, 2, 0, b"abc");
        assert!(parse(&p[..30]).is_none()); // kesik
    }

    #[test]
    fn checksums_known_vector() {
        let mut p = ipv4_tcp(A, B, 50123, 443, 1000, b"hello world");
        fix_checksums(&mut p);
        assert!(checksums_valid(&p));
        let mut u = ipv6_udp("2001:db8::1".parse().unwrap(), "2606:4700::1".parse().unwrap(), 1, 53, b"odd");
        fix_checksums(&mut u);
        assert!(checksums_valid(&u));
        // Wikipedia IPv4 başlık vektörü (toplam uzunluk 0x73) → checksum b861
        let mut h = vec![0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7];
        h.extend_from_slice(&[0, 1, 0, 2, 0, 95, 0, 0]);
        h.resize(0x73, 0);
        fix_checksums(&mut h);
        assert_eq!(&h[10..12], &[0xb8, 0x61]);
        assert!(checksums_valid(&h));
    }

    #[test]
    fn with_payload_updates_lengths_and_seq() {
        let mut p = ipv4_tcp(A, B, 50123, 443, 1000, b"hello world");
        fix_checksums(&mut p);
        let v = parse(&p).unwrap();
        let n = with_payload(&p, &v, b"abc", 10);
        assert_eq!(n.len(), 43);
        assert_eq!(u16::from_be_bytes([n[2], n[3]]), 43);
        let nv = parse(&n).unwrap();
        assert_eq!(tcp_seq(&n, &nv), 1010);
        assert_eq!(payload(&n, &nv), b"abc");
        assert!(checksums_valid(&n));
        let wrap = with_payload(&p, &v, b"x", u32::MAX);
        assert_eq!(tcp_seq(&wrap, &parse(&wrap).unwrap()), 999);
    }

    #[test]
    fn with_payload_udp_v6() {
        let p = ipv6_udp("2001:db8::1".parse().unwrap(), "2606:4700::1".parse().unwrap(), 1, 50001, b"hello");
        let v = parse(&p).unwrap();
        let n = with_payload(&p, &v, b"0123456789", 0);
        assert_eq!(u16::from_be_bytes([n[4], n[5]]), 18);
        assert_eq!(u16::from_be_bytes([n[44], n[45]]), 18);
        assert!(checksums_valid(&n));
    }

    #[test]
    fn set_ttl_and_seq() {
        let mut p = ipv4_tcp(A, B, 1, 443, 5, b"x");
        fix_checksums(&mut p);
        set_ttl(&mut p, 3);
        assert_eq!(p[8], 3);
        let v = parse(&p).unwrap();
        set_tcp_seq(&mut p, &v, 77);
        assert_eq!(tcp_seq(&p, &v), 77);
        assert!(checksums_valid(&p));
        let mut u = ipv6_udp("::1".parse().unwrap(), "::2".parse().unwrap(), 1, 2, b"x");
        set_ttl(&mut u, 4);
        assert_eq!(u[7], 4);
    }

    #[test]
    fn reads_tcp_flags() {
        let p = ipv4_tcp(A, B, 1, 443, 5, b"x");
        assert_eq!(tcp_flags(&p, &parse(&p).unwrap()), 0x18);
    }

    #[test]
    fn udp_reply_swaps() {
        let q = ipv4_udp(A, Ipv4Addr::new(195, 175, 39, 39), 61000, 53, b"query");
        let v = parse(&q).unwrap();
        let r = udp_reply(&q, &v, b"answer!");
        let rv = parse(&r).unwrap();
        assert_eq!(rv.src, v.dst);
        assert_eq!(rv.dst, v.src);
        assert_eq!((rv.src_port, rv.dst_port), (53, 61000));
        assert_eq!(payload(&r, &rv), b"answer!");
        assert_eq!(r[8], 64);
        assert!(checksums_valid(&r));
    }

    #[test]
    fn corrupt_changes_checksum() {
        let mut p = ipv4_tcp(A, B, 1, 443, 5, b"hello");
        fix_checksums(&mut p);
        let good = [p[36], p[37]];
        corrupt_l4_checksum(&mut p);
        assert_ne!([p[36], p[37]], good);
        assert!(!checksums_valid(&p));
    }
}
