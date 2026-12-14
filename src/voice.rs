//! Discord ses (UDP) IP discovery tespiti ve sahte paketler.

use crate::packet::{set_ttl, with_payload, View};
use crate::profile::VoiceProfile;
use rand::{Rng, RngCore};

/// Discord ses bağlantısının ilk paketi: 74 bayt, `00 01 00 46` ile başlar.
pub fn is_discovery(payload: &[u8]) -> bool {
    payload.len() == 74 && payload[..4] == [0x00, 0x01, 0x00, 0x46]
}

/// Gerçek paketten önce aynı hedefe gönderilecek rastgele yüklü sahte UDP paketleri.
pub fn fakes(pkt: &[u8], v: &View, p: &VoiceProfile) -> Vec<Vec<u8>> {
    let mut rng = rand::thread_rng();
    (0..p.fake_count)
        .map(|_| {
            let mut data = vec![0u8; rng.gen_range(64..=128)];
            rng.fill_bytes(&mut data);
            let mut f = with_payload(pkt, v, &data, 0);
            if let Some(t) = p.ttl {
                set_ttl(&mut f, t);
            }
            f
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::testutil::{checksums_valid, ipv4_udp};
    use crate::packet::{fix_checksums, parse, payload};
    use std::net::Ipv4Addr;

    fn discovery() -> Vec<u8> {
        let mut d = vec![0u8; 74];
        d[..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
        d
    }

    #[test]
    fn detects_discovery() {
        assert!(is_discovery(&discovery()));
        assert!(!is_discovery(&discovery()[..73]));
        let mut bad = discovery();
        bad[3] = 0x47;
        assert!(!is_discovery(&bad));
        assert!(!is_discovery(&[]));
    }

    #[test]
    fn fakes_count_and_ttl() {
        let mut p = ipv4_udp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(66, 22, 196, 10), 61000, 50007, &discovery());
        fix_checksums(&mut p);
        let v = parse(&p).unwrap();
        let out = fakes(&p, &v, &VoiceProfile { fake_count: 6, ttl: Some(3) });
        assert_eq!(out.len(), 6);
        for f in &out {
            let fv = parse(f).unwrap();
            assert_eq!((fv.dst, fv.dst_port, fv.src_port), (v.dst, 50007, 61000));
            assert_eq!(f[8], 3);
            assert!(checksums_valid(f));
            assert!((64..=128).contains(&payload(f, &fv).len()));
        }
        let out = fakes(&p, &v, &VoiceProfile { fake_count: 2, ttl: None });
        assert_eq!(out[0][8], p[8]);
    }

    #[test]
    fn zero_fakes_empty() {
        let p = ipv4_udp(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(66, 22, 196, 10), 1, 50007, &discovery());
        let v = parse(&p).unwrap();
        assert!(fakes(&p, &v, &VoiceProfile { fake_count: 0, ttl: None }).is_empty());
    }
}
