//! Birden fazla TCP segmentine yayılan ClientHello'yu birleştirme.
//!
//! Post-quantum key share ile ClientHello ~1.8 KB olur ve iki segmente bölünür; Chromium
//! uzantı sırasını karıştırdığı için SNI ikinci segmente düşebilir. İlk segment tutulur,
//! devamı gelince birleştirilip SNI aranır.

use crate::hosts::is_discord;
use crate::packet::{parse, payload, tcp_seq, with_payload, Proto, View};
use crate::tls::{parse_sni, record_len};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub enum Verdict<A> {
    /// Paket tutuldu, devamı bekleniyor.
    Hold,
    /// Discord değil: tutulan paketler olduğu gibi gönderilmeli.
    Release(Vec<(Vec<u8>, A)>),
    /// Discord: `joined` ilk segmentin başlıkları + birleşik yük; desync uygulanmalı.
    Discord { joined: Vec<u8>, addr: A, sni: String, sni_off: usize, sni_len: usize, mss: usize },
}

type Key = (IpAddr, u16, IpAddr, u16);

struct Entry<A> {
    pkts: Vec<(Vec<u8>, A)>,
    data: Vec<u8>,
    next_seq: u32,
    need: usize,
    mss: usize,
    since: Instant,
}

pub struct Reassembler<A> {
    flows: HashMap<Key, Entry<A>>,
}

impl<A: Clone> Default for Reassembler<A> {
    fn default() -> Self {
        Reassembler { flows: HashMap::new() }
    }
}

const MAX_SEGMENTS: usize = 6;
const TIMEOUT: Duration = Duration::from_millis(500);

fn key(v: &View) -> Key {
    (v.src, v.src_port, v.dst, v.dst_port)
}

impl<A: Clone> Reassembler<A> {
    /// Yeni bir ClientHello: SNI içermeyen eksik kayıtsa tutar (`true`).
    pub fn start(&mut self, pkt: &[u8], v: &View, addr: A, now: Instant) -> bool {
        let data = payload(pkt, v);
        if parse_sni(data).is_some() || self.flows.contains_key(&key(v)) {
            return false;
        }
        match record_len(data) {
            Some(need) if need > data.len() => {
                self.flows.insert(
                    key(v),
                    Entry {
                        pkts: vec![(pkt.to_vec(), addr)],
                        data: data.to_vec(),
                        next_seq: tcp_seq(pkt, v).wrapping_add(data.len() as u32),
                        need,
                        mss: data.len(),
                        since: now,
                    },
                );
                true
            }
            _ => false,
        }
    }

    /// Tutulan akışın devamı ise karar döner; akış bizim değilse `None` (paket olduğu gibi gönderilir).
    pub fn feed(&mut self, pkt: &[u8], v: &View, addr: A, _now: Instant) -> Option<Verdict<A>> {
        let k = key(v);
        let e = self.flows.get_mut(&k)?;
        let data = payload(pkt, v);
        if v.proto != Proto::Tcp || data.is_empty() || tcp_seq(pkt, v) != e.next_seq {
            return None;
        }
        e.data.extend_from_slice(data);
        e.next_seq = e.next_seq.wrapping_add(data.len() as u32);
        e.mss = e.mss.max(data.len());
        e.pkts.push((pkt.to_vec(), addr));
        if let Some((sni, off)) = parse_sni(&e.data) {
            let e = self.flows.remove(&k).unwrap();
            if !is_discord(&sni) {
                return Some(Verdict::Release(e.pkts));
            }
            let (first, first_addr) = &e.pkts[0];
            let fv = parse(first)?;
            let joined = with_payload(first, &fv, &e.data, 0);
            let sni_len = sni.len();
            return Some(Verdict::Discord { joined, addr: first_addr.clone(), sni, sni_off: off, sni_len, mss: e.mss });
        }
        if e.data.len() >= e.need || e.pkts.len() >= MAX_SEGMENTS {
            return Some(Verdict::Release(self.flows.remove(&k).unwrap().pkts));
        }
        Some(Verdict::Hold)
    }

    /// Süresi dolan (500 ms) tutulan paketleri döndürür; olduğu gibi gönderilmeli.
    pub fn expire(&mut self, now: Instant) -> Vec<(Vec<u8>, A)> {
        let stale: Vec<Key> = self
            .flows
            .iter()
            .filter(|(_, e)| now.duration_since(e.since) >= TIMEOUT)
            .map(|(k, _)| *k)
            .collect();
        stale.into_iter().flat_map(|k| self.flows.remove(&k).unwrap().pkts).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::testutil::ipv4_tcp;
    use crate::packet::fix_checksums;
    use std::net::Ipv4Addr;

    /// SNI sonda olacak şekilde büyük (key share benzeri) ClientHello.
    fn big_client_hello(sni: &str) -> Vec<u8> {
        let mut ext = vec![0x00, 0x33];
        ext.extend_from_slice(&1200u16.to_be_bytes());
        ext.extend_from_slice(&[0x42; 1200]);
        let n = sni.len() as u16;
        ext.extend_from_slice(&[0x00, 0x00]);
        ext.extend_from_slice(&(n + 5).to_be_bytes());
        ext.extend_from_slice(&(n + 3).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&n.to_be_bytes());
        ext.extend_from_slice(sni.as_bytes());
        let mut hs = vec![0x03, 0x03];
        hs.extend_from_slice(&[0xAB; 32]);
        hs.push(0);
        hs.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ext);
        let mut r = vec![0x16, 0x03, 0x01];
        r.extend_from_slice(&((hs.len() + 4) as u16).to_be_bytes());
        r.extend_from_slice(&[0x01, 0, (hs.len() >> 8) as u8, hs.len() as u8]);
        r.extend_from_slice(&hs);
        r
    }

    const SRC: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const DST: Ipv4Addr = Ipv4Addr::new(162, 159, 135, 232);

    fn segs(sni: &str, cut: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let ch = big_client_hello(sni);
        let mut a = ipv4_tcp(SRC, DST, 50000, 443, 7000, &ch[..cut]);
        let mut b = ipv4_tcp(SRC, DST, 50000, 443, 7000 + cut as u32, &ch[cut..]);
        fix_checksums(&mut a);
        fix_checksums(&mut b);
        (a, b, ch)
    }

    #[test]
    fn holds_incomplete_without_sni() {
        let (a, _, ch) = segs("gateway.discord.gg", 1000);
        assert!(parse_sni(&ch[..1000]).is_none());
        assert_eq!(record_len(&ch), Some(ch.len()));
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert!(r.start(&a, &parse(&a).unwrap(), 1u8, now));
    }

    #[test]
    fn does_not_hold_complete_or_sni_present() {
        let ch = big_client_hello("discord.com");
        let mut full = ipv4_tcp(SRC, DST, 1, 443, 0, &ch);
        fix_checksums(&mut full);
        let mut r = Reassembler::default();
        assert!(!r.start(&full, &parse(&full).unwrap(), 1u8, Instant::now()));
    }

    #[test]
    fn joins_discord_two_segments() {
        let (a, b, ch) = segs("gateway.discord.gg", 1000);
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert!(r.start(&a, &parse(&a).unwrap(), 1u8, now));
        match r.feed(&b, &parse(&b).unwrap(), 2u8, now) {
            Some(Verdict::Discord { joined, addr, sni, sni_off, sni_len, mss }) => {
                let jv = parse(&joined).unwrap();
                assert_eq!(payload(&joined, &jv), &ch[..]);
                assert_eq!(addr, 1);
                assert_eq!(sni, "gateway.discord.gg");
                assert_eq!(&ch[sni_off..sni_off + sni_len], b"gateway.discord.gg");
                assert_eq!(mss, 1000);
            }
            _ => panic!("Discord kararı bekleniyordu"),
        }
        // akış bitti: aynı paket artık bizim değil
        assert!(r.feed(&b, &parse(&b).unwrap(), 2u8, now).is_none());
    }

    #[test]
    fn releases_non_discord_unchanged() {
        let (a, b, _) = segs("www.example.com", 1000);
        let mut r = Reassembler::default();
        let now = Instant::now();
        r.start(&a, &parse(&a).unwrap(), 1u8, now);
        match r.feed(&b, &parse(&b).unwrap(), 2u8, now) {
            Some(Verdict::Release(pk)) => assert_eq!(pk, vec![(a.clone(), 1u8), (b.clone(), 2u8)]),
            _ => panic!("Release bekleniyordu"),
        }
    }

    #[test]
    fn unrelated_or_wrong_seq_passes() {
        let (a, b, ch) = segs("gateway.discord.gg", 1000);
        let mut r = Reassembler::default();
        let now = Instant::now();
        r.start(&a, &parse(&a).unwrap(), 1u8, now);
        let mut wrong = ipv4_tcp(SRC, DST, 50000, 443, 1, &ch[1000..]);
        fix_checksums(&mut wrong);
        assert!(r.feed(&wrong, &parse(&wrong).unwrap(), 3u8, now).is_none());
        let mut other = ipv4_tcp(SRC, DST, 50001, 443, 8000, &ch[1000..]);
        fix_checksums(&mut other);
        assert!(r.feed(&other, &parse(&other).unwrap(), 3u8, now).is_none());
        assert!(matches!(r.feed(&b, &parse(&b).unwrap(), 2u8, now), Some(Verdict::Discord { .. })));
    }

    #[test]
    fn expire_releases_stale() {
        let (a, _, _) = segs("gateway.discord.gg", 1000);
        let mut r = Reassembler::default();
        let t0 = Instant::now();
        r.start(&a, &parse(&a).unwrap(), 1u8, t0);
        assert!(r.expire(t0 + Duration::from_millis(100)).is_empty());
        assert_eq!(r.expire(t0 + Duration::from_millis(600)), vec![(a.clone(), 1u8)]);
        assert!(r.expire(t0 + Duration::from_millis(700)).is_empty());
    }

    #[test]
    fn three_segments() {
        let ch = big_client_hello("media.discordapp.net");
        let cuts = [0, 600, 1200, ch.len()];
        let mut pk = vec![];
        for w in cuts.windows(2) {
            let mut p = ipv4_tcp(SRC, DST, 50000, 443, 7000 + w[0] as u32, &ch[w[0]..w[1]]);
            fix_checksums(&mut p);
            pk.push(p);
        }
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert!(r.start(&pk[0], &parse(&pk[0]).unwrap(), 0u8, now));
        assert!(matches!(r.feed(&pk[1], &parse(&pk[1]).unwrap(), 1u8, now), Some(Verdict::Hold)));
        assert!(matches!(r.feed(&pk[2], &parse(&pk[2]).unwrap(), 2u8, now), Some(Verdict::Discord { .. })));
    }
}
