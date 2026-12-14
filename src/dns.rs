//! DNS sorgu ayrıştırma, cevap üretme ve DoH çözümleyici.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

pub struct Query {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    pub question_end: usize,
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

/// Tek sorulu, sıkıştırmasız standart bir sorguyu ayrıştırır; aksi halde `None`.
pub fn parse_query(payload: &[u8]) -> Option<Query> {
    if payload.len() < 12 || payload[2] & 0x80 != 0 || u16_at(payload, 4)? != 1 {
        return None;
    }
    let mut i = 12;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *payload.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || i + len > payload.len() || payload[i..i + len].contains(&b'.') {
            return None;
        }
        labels.push(String::from_utf8_lossy(&payload[i..i + len]).into_owned());
        i += len;
        if i > 12 + 255 {
            return None;
        }
    }
    let qtype = u16_at(payload, i)?;
    u16_at(payload, i + 2)?; // qclass
    Some(Query { id: u16_at(payload, 0)?, name: labels.join("."), qtype, question_end: i + 4 })
}

/// Sorguya A (qtype 1) veya AAAA (qtype 28) cevabı üretir; diğer tipler için boş NOERROR.
pub fn build_response(query: &[u8], q: &Query, ips: &[IpAddr], ttl: u32, rcode: u8) -> Vec<u8> {
    let answers: Vec<&IpAddr> = ips
        .iter()
        .filter(|ip| matches!((q.qtype, ip), (1, IpAddr::V4(_)) | (28, IpAddr::V6(_))))
        .collect();
    let mut r = Vec::with_capacity(q.question_end + answers.len() * 28);
    r.extend_from_slice(&q.id.to_be_bytes());
    r.push(0x80 | (query[2] & 0x01));
    r.push(0x80 | (rcode & 0x0F));
    r.extend_from_slice(&[0, 1]);
    r.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    r.extend_from_slice(&[0, 0, 0, 0]);
    r.extend_from_slice(&query[12..q.question_end]);
    for ip in answers {
        r.extend_from_slice(&[0xC0, 0x0C]);
        r.extend_from_slice(&q.qtype.to_be_bytes());
        r.extend_from_slice(&[0, 1]);
        r.extend_from_slice(&ttl.to_be_bytes());
        match ip {
            IpAddr::V4(a) => {
                r.extend_from_slice(&[0, 4]);
                r.extend_from_slice(&a.octets());
            }
            IpAddr::V6(a) => {
                r.extend_from_slice(&[0, 16]);
                r.extend_from_slice(&a.octets());
            }
        }
    }
    r
}

/// Bir ad alanını (pointer'lar dahil) atlar; sonraki ofseti döndürür.
fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *b.get(i)? as usize;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xC0 == 0xC0 {
            b.get(i + 1)?;
            return Some(i + 2);
        }
        i += 1 + len;
    }
}

/// Cevaptaki `qtype` tipindeki adresleri ve en küçük TTL'i döndürür (cevap yoksa TTL 60).
pub fn parse_answers(resp: &[u8], qtype: u16) -> Option<(Vec<IpAddr>, u32)> {
    if resp.len() < 12 {
        return None;
    }
    let qd = u16_at(resp, 4)?;
    let an = u16_at(resp, 6)?;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(resp, i)? + 4;
    }
    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for _ in 0..an {
        i = skip_name(resp, i)?;
        let ty = u16_at(resp, i)?;
        let ttl = u32::from_be_bytes(resp.get(i + 4..i + 8)?.try_into().ok()?);
        let rdlen = u16_at(resp, i + 8)? as usize;
        let rdata = resp.get(i + 10..i + 10 + rdlen)?;
        i += 10 + rdlen;
        if ty != qtype {
            continue;
        }
        let ip = match (ty, rdlen) {
            (1, 4) => IpAddr::from(<[u8; 4]>::try_from(rdata).ok()?),
            (28, 16) => IpAddr::from(<[u8; 16]>::try_from(rdata).ok()?),
            _ => continue,
        };
        ips.push(ip);
        min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
    }
    Some((ips, min_ttl.unwrap_or(60)))
}

/// DoH için standart sorgu (id 0, RD=1).
pub fn encode_query(name: &str, qtype: u16) -> Vec<u8> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let mut q = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.').filter(|l| !l.is_empty()) {
        q.push(l.len().min(63) as u8);
        q.extend_from_slice(&l.as_bytes()[..l.len().min(63)]);
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    q
}

/// Cevabın RCODE değeri (0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN...).
pub fn rcode(resp: &[u8]) -> Option<u8> {
    if resp.len() < 12 {
        return None;
    }
    Some(resp[3] & 0x0F)
}

pub struct Resolved {
    pub ips: Vec<IpAddr>,
    pub ttl: u32,
    pub rcode: u8,
}

pub const DOH_ENDPOINTS: &[&str] = &["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];

pub type Fetch = Box<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync>;

pub struct Resolver {
    fetch: Fetch,
    cache: Mutex<HashMap<(String, u16), (Vec<IpAddr>, u8, Instant)>>,
}

impl Resolver {
    pub fn new(fetch: Fetch) -> Self { Resolver { fetch, cache: Mutex::new(HashMap::new()) } }

    /// RFC 8484 GET ile Cloudflare, olmazsa Google DoH.
    pub fn doh() -> Self {
        use base64::Engine;
        use std::io::Read;
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_millis(1500)).build();
        Resolver::new(Box::new(move |q: &[u8]| {
            let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(q);
            let mut last = String::new();
            for ep in DOH_ENDPOINTS {
                let res = agent
                    .get(&format!("{ep}?dns={enc}"))
                    .set("accept", "application/dns-message")
                    .call();
                match res {
                    Ok(r) => {
                        let mut body = Vec::new();
                        match r.into_reader().take(65535).read_to_end(&mut body) {
                            Ok(_) => return Ok(body),
                            Err(e) => last = format!("{ep}: {e}"),
                        }
                    }
                    Err(e) => last = format!("{ep}: {e}"),
                }
            }
            Err(last)
        }))
    }

    pub fn resolve(&self, name: &str, qtype: u16) -> Result<Resolved, String> {
        let key = (name.trim_end_matches('.').to_ascii_lowercase(), qtype);
        let now = Instant::now();
        if let Some((ips, rcode, until)) = self.cache.lock().unwrap().get(&key) {
            if now < *until {
                let ttl = (*until - now).as_secs().max(1) as u32;
                return Ok(Resolved { ips: ips.clone(), ttl, rcode: *rcode });
            }
        }
        let resp = (self.fetch)(&encode_query(&key.0, qtype))?;
        let rcode = rcode(&resp).ok_or("bozuk DoH cevabı")?;
        let (ips, ttl) = parse_answers(&resp, qtype).ok_or("bozuk DoH cevabı")?;
        let ttl = ttl.max(30);
        let until = now + Duration::from_secs(ttl as u64);
        self.cache.lock().unwrap().insert(key, (ips.clone(), rcode, until));
        Ok(Resolved { ips, ttl, rcode })
    }
}

/// Discord'a ait olduğu bilinen IP'ler (ekleme sırasıyla) ve değişiklik sayacı.
#[derive(Default)]
pub struct DiscordIps {
    inner: RwLock<(HashSet<IpAddr>, Vec<IpAddr>)>,
    version: AtomicU64,
}

impl DiscordIps {
    pub fn insert_all(&self, ips: &[IpAddr]) {
        let mut g = self.inner.write().unwrap();
        let mut changed = false;
        for ip in ips {
            if g.0.insert(*ip) {
                g.1.push(*ip);
                changed = true;
            }
        }
        if changed {
            self.version.fetch_add(1, Ordering::SeqCst);
        }
    }
    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.inner.read().unwrap().0.contains(ip)
    }
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::SeqCst)
    }
    /// En son eklenen en fazla `max` IP (eskiden yeniye).
    pub fn snapshot(&self, max: usize) -> Vec<IpAddr> {
        let g = self.inner.read().unwrap();
        g.1[g.1.len().saturating_sub(max)..].to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn qname(name: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for l in name.split('.') {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }

    fn query(id: u16, name: &str, qtype: u16, edns: bool) -> Vec<u8> {
        let mut q = id.to_be_bytes().to_vec();
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, edns as u8]);
        q.extend_from_slice(&qname(name));
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        if edns {
            q.extend_from_slice(&[0, 0x00, 0x29, 0x10, 0x00, 0, 0, 0, 0, 0, 0]);
        }
        q
    }

    #[test]
    fn parses_a_query() {
        let q = parse_query(&query(0xBEEF, "discord.com", 1, false)).unwrap();
        assert_eq!(q.id, 0xBEEF);
        assert_eq!(q.name, "discord.com");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.question_end, 12 + 13 + 4);
    }

    #[test]
    fn query_with_edns_parses() {
        let raw = query(1, "gateway.discord.gg", 28, true);
        let q = parse_query(&raw).unwrap();
        assert_eq!(q.qtype, 28);
        assert_eq!(q.question_end, 12 + 20 + 4);
    }

    #[test]
    fn rejects_label_with_dot() {
        let mut q = 1u16.to_be_bytes().to_vec();
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        q.push(11);
        q.extend_from_slice(b"discord.com");
        q.push(4);
        q.extend_from_slice(b"evil");
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert!(parse_query(&q).is_none());
    }

    #[test]
    fn rcode_passes_through() {
        let raw = query(5, "nope.discord.com", 1, false);
        let q = parse_query(&raw).unwrap();
        let resp = build_response(&raw, &q, &[], 60, 3);
        assert_eq!(resp[3] & 0x0F, 3);
        assert_eq!(rcode(&resp), Some(3));
        assert_eq!(rcode(&[0; 3]), None);
    }

    #[test]
    fn resolver_returns_rcode_and_remaining_ttl() {
        let r = Resolver::new(Box::new(|_q: &[u8]| Ok(cname_response())));
        let a = r.resolve("cdn.discordapp.com", 1).unwrap();
        assert_eq!((a.ttl, a.rcode), (50, 0));
        std::thread::sleep(Duration::from_millis(1100));
        let b = r.resolve("cdn.discordapp.com", 1).unwrap();
        assert!(b.ttl < 50 && b.ttl >= 48, "kalan TTL {}", b.ttl);
        let mut nx = cname_response();
        nx[3] = 0x83;
        let r = Resolver::new(Box::new(move |_q: &[u8]| Ok(nx.clone())));
        assert_eq!(r.resolve("x.discord.com", 1).unwrap().rcode, 3);
    }

    #[test]
    fn rejects_odd_queries() {
        let mut r = query(1, "discord.com", 1, false);
        r[2] |= 0x80; // QR=1
        assert!(parse_query(&r).is_none());
        let mut r = query(1, "discord.com", 1, false);
        r[5] = 2; // QDCOUNT=2
        assert!(parse_query(&r).is_none());
        let mut r = query(1, "discord.com", 1, false);
        r[12] = 0xC0; // sıkıştırılmış ad
        assert!(parse_query(&r).is_none());
        let r = query(1, "discord.com", 1, false);
        for n in 0..r.len() {
            assert!(parse_query(&r[..n]).is_none(), "prefix {n}");
        }
    }

    #[test]
    fn response_round_trip() {
        let raw = query(0x1234, "discord.com", 1, true);
        let q = parse_query(&raw).unwrap();
        let ips: Vec<IpAddr> = vec!["1.2.3.4".parse().unwrap(), "::1".parse().unwrap()];
        let resp = build_response(&raw, &q, &ips, 120, 0);
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(resp[2] & 0x80, 0x80); // QR
        assert_eq!(resp[2] & 0x01, 0x01); // RD kopyalandı
        assert_eq!(&resp[6..8], &[0, 1]); // ANCOUNT
        assert_eq!(&resp[10..12], &[0, 0]); // ARCOUNT
        let (got, ttl) = parse_answers(&resp, 1).unwrap();
        assert_eq!(got, vec!["1.2.3.4".parse::<IpAddr>().unwrap()]);
        assert_eq!(ttl, 120);
    }

    #[test]
    fn aaaa_only_v6() {
        let raw = query(7, "discord.com", 28, false);
        let q = parse_query(&raw).unwrap();
        let resp = build_response(&raw, &q, &["1.2.3.4".parse().unwrap()], 60, 0);
        assert_eq!(&resp[6..8], &[0, 0]);
        assert_eq!(resp[3] & 0x0F, 0); // RCODE 0
        let resp = build_response(&raw, &q, &["2606:4700::1".parse().unwrap()], 60, 0);
        let (got, _) = parse_answers(&resp, 28).unwrap();
        assert_eq!(got, vec!["2606:4700::1".parse::<IpAddr>().unwrap()]);
    }

    fn cname_response() -> Vec<u8> {
        let mut r = query(9, "cdn.discordapp.com", 1, false);
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 2; // ANCOUNT 2
        // CNAME: ad=ptr 12, tip 5, sınıf 1, ttl 300, rdata "x" + ptr 16
        r.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 1, 44, 0, 4, 1, b'x', 0xC0, 16]);
        let cname_at = r.len() - 16 + 12;
        // A: ad=ptr cname, ttl 50, 162.159.130.233
        r.extend_from_slice(&[0xC0, cname_at as u8, 0, 1, 0, 1, 0, 0, 0, 50, 0, 4, 162, 159, 130, 233]);
        r
    }

    #[test]
    fn parse_answers_follows_cname() {
        let (ips, ttl) = parse_answers(&cname_response(), 1).unwrap();
        assert_eq!(ips, vec!["162.159.130.233".parse::<IpAddr>().unwrap()]);
        assert_eq!(ttl, 50);
    }

    #[test]
    fn parse_answers_garbage_never_panics() {
        let r = cname_response();
        for n in 0..r.len() {
            let _ = parse_answers(&r[..n], 1);
        }
        let mut loopy = r.clone();
        let n = loopy.len();
        loopy[n - 16] = 0xC0;
        loopy[n - 15] = (n - 16) as u8; // kendine işaret eden pointer
        let _ = parse_answers(&loopy, 1);
    }

    #[test]
    fn encode_query_parses() {
        let raw = encode_query("discord.com.", 28);
        let q = parse_query(&raw).unwrap();
        assert_eq!(q.name, "discord.com");
        assert_eq!(q.qtype, 28);
        assert_eq!(raw[2] & 0x01, 0x01);
    }

    #[test]
    fn resolver_caches() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let r = Resolver::new(Box::new(move |_q: &[u8]| {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(cname_response())
        }));
        let a = r.resolve("cdn.discordapp.com", 1).unwrap();
        let b = r.resolve("cdn.discordapp.com", 1).unwrap();
        assert_eq!(a.ips, b.ips);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn resolver_error_propagates() {
        let r = Resolver::new(Box::new(|_q: &[u8]| Err("down".to_string())));
        assert!(r.resolve("discord.com", 1).is_err());
    }

    #[test]
    fn discord_ips_set() {
        let s = DiscordIps::default();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(!s.contains(&ip));
        s.insert_all(&[ip]);
        assert!(s.contains(&ip));
    }

    #[test]
    fn discord_ips_version_and_snapshot() {
        let s = DiscordIps::default();
        let v0 = s.version();
        let a: IpAddr = "1.1.1.1".parse().unwrap();
        let b: IpAddr = "2.2.2.2".parse().unwrap();
        let c: IpAddr = "3.3.3.3".parse().unwrap();
        s.insert_all(&[a, b]);
        let v1 = s.version();
        assert!(v1 > v0);
        s.insert_all(&[a]); // yeni değil → sürüm değişmez
        assert_eq!(s.version(), v1);
        s.insert_all(&[c]);
        assert_eq!(s.snapshot(10), vec![a, b, c]);
        assert_eq!(s.snapshot(2), vec![b, c]); // en yeniler
    }

    #[test]
    #[ignore]
    fn doh_live() {
        let a = Resolver::doh().resolve("discord.com", 1).unwrap();
        assert!(!a.ips.is_empty());
    }
}
