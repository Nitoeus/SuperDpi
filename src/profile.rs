//! Desync profilleri.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FakeMode {
    /// Sahte paket bu TTL ile gönderilir; sunucuya ulaşmadan düşer.
    Ttl(u8),
    /// Sahte paketin TCP checksum'ı bozuk; sunucu atar.
    BadChecksum,
    /// Sahte paketin sıra numarası pencere dışında; sunucu atar.
    BadSeq,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsProfile {
    /// ClientHello'nun ilk `head_split` baytı 1'er baytlık segmentlere bölünür.
    /// Superonline DPI'ı ~24'ten fazla segmenti birleştirmiyor (ölçüm: 40 → 6/6 alan adı geçti).
    pub head_split: u16,
    pub split_at_sni: bool,
    pub disorder: bool,
    pub fake: Option<FakeMode>,
    pub fake_count: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoiceProfile {
    pub fake_count: u8,
    pub ttl: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub id: u8,
    pub name: &'static str,
    pub tls: TlsProfile,
    pub voice: VoiceProfile,
}

const fn tls(head_split: u16, fake: Option<FakeMode>) -> TlsProfile {
    TlsProfile {
        head_split,
        split_at_sni: true,
        disorder: false,
        fake,
        fake_count: if fake.is_some() { 2 } else { 0 },
    }
}

const PROFILES: [Profile; 4] = [
    Profile {
        id: 1,
        name: "multisplit",
        tls: tls(40, None),
        voice: VoiceProfile { fake_count: 6, ttl: Some(3) },
    },
    Profile {
        id: 2,
        name: "multisplit-64",
        tls: tls(64, None),
        voice: VoiceProfile { fake_count: 10, ttl: None },
    },
    Profile {
        id: 3,
        name: "multisplit+fake-ttl",
        tls: tls(40, Some(FakeMode::Ttl(3))),
        voice: VoiceProfile { fake_count: 6, ttl: Some(3) },
    },
    Profile {
        id: 4,
        name: "split+fake-ttl",
        tls: tls(0, Some(FakeMode::Ttl(3))),
        voice: VoiceProfile { fake_count: 6, ttl: Some(3) },
    },
];

pub fn all() -> Vec<Profile> {
    PROFILES.to_vec()
}

pub fn get(id: u8) -> Option<Profile> {
    PROFILES.iter().find(|p| p.id == id).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_profiles_ids_1_to_4() {
        let ids: Vec<u8> = all().iter().map(|p| p.id).collect();
        assert_eq!(ids, vec![1, 2, 3, 4]);
    }

    #[test]
    fn profile_values() {
        let p1 = get(1).unwrap();
        assert_eq!(p1.name, "multisplit");
        assert_eq!((p1.tls.head_split, p1.tls.split_at_sni, p1.tls.fake), (40, true, None));
        assert_eq!(p1.voice, VoiceProfile { fake_count: 6, ttl: Some(3) });
        let p2 = get(2).unwrap();
        assert_eq!((p2.tls.head_split, p2.tls.fake), (64, None));
        assert_eq!(p2.voice, VoiceProfile { fake_count: 10, ttl: None });
        let p3 = get(3).unwrap();
        assert_eq!((p3.tls.head_split, p3.tls.fake), (40, Some(FakeMode::Ttl(3))));
        let p4 = get(4).unwrap();
        assert_eq!((p4.tls.head_split, p4.tls.fake), (0, Some(FakeMode::Ttl(3))));
    }

    #[test]
    fn unknown_ids() {
        assert!(get(0).is_none());
        assert!(get(5).is_none());
    }
}
