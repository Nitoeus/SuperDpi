//! Paket yakalama motoru: WinDivert tutamaçları ve iş parçacıkları.

use crate::divert::{Addr, Handle};
use std::collections::HashSet;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Sender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use superdpi::dns::{build_response, parse_query, DiscordIps, Query, Resolver};
use superdpi::hosts::is_discord;
use superdpi::packet::{self, Proto, View};
use superdpi::profile::Profile;
use superdpi::reasm::{Reassembler, Verdict};
use superdpi::{tls, voice};

const F_DNS: &str = "outbound and udp.DstPort == 53";
const F_QUIC: &str = "outbound and udp.DstPort == 443 and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0xC0";
const F_VOICE: &str = "outbound and udp.DstPort >= 50000 and udp.DstPort <= 65535 and udp.PayloadLength == 74 and udp.Payload32[0] == 0x00010046";

/// WINDIVERT_MTU_MAX (40 + 0xFFFF).
const BUF_LEN: usize = 40 + 0xFFFF;
/// TLS filtresine yazılacak en fazla Discord IP'si (WinDivert filtre boyutu sınırı).
const MAX_FILTER_IPS: usize = 64;
const DNS_WORKERS: usize = 4;

#[derive(Default)]
pub struct Stats {
    pub dns: AtomicU64,
    pub tls: AtomicU64,
    pub quic: AtomicU64,
    pub voice: AtomicU64,
}

#[derive(Clone)]
pub struct Log {
    pub tx: Sender<String>,
    pub verbose: Arc<AtomicBool>,
}

impl Log {
    pub fn info(&self, s: impl Into<String>) {
        let _ = self.tx.send(s.into());
    }
    pub fn debug(&self, f: impl FnOnce() -> String) {
        if self.verbose.load(Ordering::Relaxed) {
            let _ = self.tx.send(f());
        }
    }
}

pub struct Engine {
    handles: Vec<Arc<Handle>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

fn send(h: &Handle, pkt: &[u8], addr: &Addr, log: &Log) {
    if let Err(e) = h.send(pkt, addr) {
        log.debug(|| format!("gönderme hatası: {e}"));
    }
}

/// Değiştirdiğimiz paketleri gönderir; checksum'lara sürücü dokunmaz.
fn send_crafted(h: &Handle, pkts: &[Vec<u8>], addr: &Addr, log: &Log) {
    let mut a = *addr;
    a.mark_checksums_valid();
    for p in pkts {
        send(h, p, &a, log);
    }
}

/// Tutamaç kapanana (shutdown + kuyruk boş) kadar paket alır.
fn recv_loop(name: &str, h: &Handle, log: &Log, mut f: impl FnMut(&[u8], &Addr)) {
    let mut buf = vec![0u8; BUF_LEN];
    loop {
        match h.recv(&mut buf) {
            Ok((n, addr)) => {
                // Bir paketteki hata tutamacı kilitleyip trafiği kesmesin: paketi olduğu gibi geri gönder.
                let pkt = &buf[..n];
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(pkt, &addr))).is_err() {
                    log.info(format!("[{name}] paket işlenirken hata; değiştirilmeden gönderildi"));
                    let _ = h.send(pkt, &addr);
                }
            }
            Err(e) => match e.raw_os_error() {
                // ERROR_INVALID_HANDLE, ERROR_NO_DATA, ERROR_OPERATION_ABORTED: kapatıldı.
                Some(6) | Some(232) | Some(995) => return,
                _ => {
                    log.info(format!("[{name}] alma hatası: {e}"));
                    std::thread::sleep(Duration::from_millis(200));
                }
            },
        }
    }
}

struct DnsJob {
    pkt: Vec<u8>,
    addr: Addr,
    v: View,
    q: Query,
}

fn open(filter: &str) -> io::Result<Arc<Handle>> {
    Handle::open(filter, 0).map(Arc::new)
}

impl Engine {
    pub fn start(p: Profile, log: Log, stats: Arc<Stats>) -> io::Result<Engine> {
        let resolver = Arc::new(Resolver::doh());
        let ips = Arc::new(DiscordIps::default());
        let stop = Arc::new(AtomicBool::new(false));

        // Önce tutamaçlar: DNS önbelleği temizlendiğinde Discord sorguları zaten bizden geçsin.
        let hd = open(F_DNS)?;
        let hq = open(F_QUIC)?;
        let hv = open(F_VOICE)?;
        let ht = open(&tls::tls_filter(&[]))?;
        let handles = vec![hd.clone(), hq.clone(), hv.clone()];
        let _ = std::process::Command::new("ipconfig").arg("/flushdns").output();

        let mut threads = Vec::new();

        // Bilinen Discord adreslerini arka planda ısıt (QUIC/TLS IP eşlemesi için).
        // Beklenmez: DoH yavaşsa durdurma gecikmesin.
        {
            let (resolver, ips, log) = (resolver.clone(), ips.clone(), log.clone());
            std::thread::spawn(move || {
                for name in ["discord.com", "gateway.discord.gg", "cdn.discordapp.com", "media.discordapp.net"] {
                    match resolver.resolve(name, 1) {
                        Ok(r) => ips.insert_all(&r.ips),
                        Err(e) => log.info(format!("DoH hatası ({name}): {e}")),
                    }
                }
            });
        }

        // DNS: sınırlı kuyruk + sabit işçi havuzu; kuyruk doluysa sorgu ISS'e bırakılır.
        let (job_tx, job_rx) = sync_channel::<DnsJob>(64);
        let job_rx = Arc::new(Mutex::new(job_rx));
        for _ in 0..DNS_WORKERS {
            let (h, rx, resolver, ips, log, stats) =
                (hd.clone(), job_rx.clone(), resolver.clone(), ips.clone(), log.clone(), stats.clone());
            threads.push(std::thread::spawn(move || loop {
                let job = match rx.lock().unwrap().recv() {
                    Ok(j) => j,
                    Err(_) => return,
                };
                match resolver.resolve(&job.q.name, job.q.qtype) {
                    Ok(r) => {
                        ips.insert_all(&r.ips);
                        log.debug(|| format!("DNS {} -> {:?}", job.q.name, r.ips));
                        let body = build_response(packet::payload(&job.pkt, &job.v), &job.q, &r.ips, r.ttl, r.rcode);
                        let reply = packet::udp_reply(&job.pkt, &job.v, &body);
                        let mut a = job.addr;
                        a.set_outbound(false);
                        send_crafted(&h, &[reply], &a, &log);
                        stats.dns.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        log.info(format!("DoH hatası ({}): {e}; ISS DNS'ine bırakıldı", job.q.name));
                        send(&h, &job.pkt, &job.addr, &log);
                    }
                }
            }));
        }
        {
            let (h, log) = (hd.clone(), log.clone());
            threads.push(std::thread::spawn(move || {
                let job_tx = job_tx;
                recv_loop("dns", &h, &log, |pkt, addr| {
                    let q = packet::parse(pkt)
                        .filter(|v| v.proto == Proto::Udp)
                        .and_then(|v| parse_query(packet::payload(pkt, &v)).map(|q| (v, q)));
                    let Some((v, q)) = q.filter(|(_, q)| is_discord(&q.name)) else {
                        return send(&h, pkt, addr, &log);
                    };
                    let job = DnsJob { pkt: pkt.to_vec(), addr: *addr, v, q };
                    if let Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) = job_tx.try_send(job) {
                        send(&h, &job.pkt, &job.addr, &log);
                    }
                });
            }));
        }

        {
            let (ips, log, stats, stop) = (ips.clone(), log.clone(), stats.clone(), stop.clone());
            threads.push(std::thread::spawn(move || tls_manager(ht, p, ips, stop, log, stats)));
        }

        {
            let (h, ips, log, stats) = (hq.clone(), ips.clone(), log.clone(), stats.clone());
            threads.push(std::thread::spawn(move || {
                let mut logged = HashSet::new();
                recv_loop("quic", &h, &log, |pkt, addr| match packet::parse(pkt) {
                    // Discord'a QUIC'i düşür: istemci TCP/TLS'e geri döner.
                    Some(v) if !addr.impostor() && ips.contains(&v.dst) => {
                        stats.quic.fetch_add(1, Ordering::Relaxed);
                        if logged.insert(v.dst) {
                            log.debug(|| format!("QUIC {} düşürülüyor", v.dst));
                        }
                    }
                    _ => send(&h, pkt, addr, &log),
                });
            }));
        }

        {
            let (h, log, stats) = (hv.clone(), log.clone(), stats.clone());
            threads.push(std::thread::spawn(move || {
                recv_loop("voice", &h, &log, |pkt, addr| {
                    if let Some(v) = packet::parse(pkt).filter(|v| v.proto == Proto::Udp && !addr.impostor()) {
                        if voice::is_discovery(packet::payload(pkt, &v)) {
                            log.debug(|| format!("SES {}:{} sahte x{}", v.dst, v.dst_port, p.voice.fake_count));
                            send_crafted(&h, &voice::fakes(pkt, &v, &p.voice), addr, &log);
                            stats.voice.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    send(&h, pkt, addr, &log);
                });
            }));
        }

        log.info(format!("Başladı: profil {} ({})", p.id, p.name));
        Ok(Engine { handles, stop, threads })
    }

    pub fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        for h in &self.handles {
            h.shutdown();
        }
        for t in self.threads {
            let _ = t.join();
        }
    }
}

/// Motor açıkken Discord'a gerçek TLS bağlantısı dener; sonucu kayda yazar.
pub fn self_test(log: Log) {
    std::thread::spawn(move || {
        let resolver = Resolver::doh();
        for host in ["discord.com", "gateway.discord.gg", "cdn.discordapp.com"] {
            let ip = match resolver.resolve(host, 1) {
                Ok(r) if !r.ips.is_empty() => r.ips[0],
                Ok(_) => {
                    log.info(format!("TEST {host}: DoH boş cevap"));
                    continue;
                }
                Err(e) => {
                    log.info(format!("TEST {host}: DoH hatası {e}"));
                    continue;
                }
            };
            let agent = ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(6))
                .resolver(move |_: &str| Ok(vec![std::net::SocketAddr::new(ip, 443)]))
                .build();
            let t = Instant::now();
            let res = agent.get(&format!("https://{host}/")).call();
            let ms = t.elapsed().as_millis();
            match res {
                Ok(r) => log.info(format!("TEST {host} ({ip}): BAŞARILI HTTP {} ({ms} ms)", r.status())),
                Err(ureq::Error::Status(code, _)) => {
                    log.info(format!("TEST {host} ({ip}): BAŞARILI HTTP {code} ({ms} ms)"))
                }
                Err(e) => log.info(format!("TEST {host} ({ip}): BAŞARISIZ {e} ({ms} ms)")),
            }
        }
    });
}

type Reasm = Arc<Mutex<Reassembler<Addr>>>;

/// TLS tutamacını yönetir: Discord IP listesi büyüdükçe filtreyi yeniler, süresi dolan
/// tutulmuş segmentleri bırakır.
fn tls_manager(first: Arc<Handle>, p: Profile, ips: Arc<DiscordIps>, stop: Arc<AtomicBool>, log: Log, stats: Arc<Stats>) {
    let reasm: Reasm = Arc::new(Mutex::new(Reassembler::default()));
    let spawn = |h: Arc<Handle>, set: HashSet<std::net::IpAddr>| {
        let (reasm, log, stats) = (reasm.clone(), log.clone(), stats.clone());
        std::thread::spawn(move || tls_worker(h, set, p, reasm, log, stats))
    };
    let mut cur = first;
    let mut worker = spawn(cur.clone(), HashSet::new());
    let mut ver = 0u64;
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
        let released = reasm.lock().unwrap().expire(Instant::now());
        if !released.is_empty() {
            log.debug(|| format!("TANI zaman aşımı: {} tutulan segment değiştirilmeden bırakıldı", released.len()));
        }
        for (pkt, a) in released {
            send(&cur, &pkt, &a, &log);
        }
        let v = ips.version();
        if v == ver {
            continue;
        }
        ver = v;
        let snap = ips.snapshot(MAX_FILTER_IPS);
        match Handle::open(&tls::tls_filter(&snap), 0) {
            Ok(h) => {
                let h = Arc::new(h);
                let new_worker = spawn(h.clone(), snap.iter().copied().collect());
                cur.shutdown();
                let _ = worker.join();
                cur = h;
                worker = new_worker;
                log.debug(|| format!("TLS filtresi {} Discord IP'si ile yenilendi", snap.len()));
            }
            Err(e) => log.info(format!("TLS filtresi yenilenemedi: {e}")),
        }
    }
    cur.shutdown();
    let _ = worker.join();
    let far = Instant::now() + Duration::from_secs(3600);
    let released = reasm.lock().unwrap().expire(far);
    for (pkt, a) in released {
        send(&cur, &pkt, &a, &log);
    }
}

fn tls_worker(
    h: Arc<Handle>,
    filter_ips: HashSet<std::net::IpAddr>,
    p: Profile,
    reasm: Reasm,
    log: Log,
    stats: Arc<Stats>,
) {
    recv_loop("tls", &h.clone(), &log, |pkt, addr| {
        // Enjekte edilmiş (bizim) paketlere ve SYN/RST/FIN taşıyanlara dokunma.
        let parsed = packet::parse(pkt);
        let v = match parsed {
            Some(v) if v.proto == Proto::Tcp && !addr.impostor() && packet::tcp_flags(pkt, &v) & 0x07 == 0 => v,
            _ => {
                let is_ch = parsed.map_or(false, |v| {
                    let d = packet::payload(pkt, &v);
                    d.first() == Some(&0x16) && d.get(5) == Some(&0x01)
                });
                if parsed.is_none() || is_ch {
                    log.debug(|| {
                        format!(
                            "TANI tls atlandı: len={} parse={} impostor={} flags={:#04x} ilk={:02x?}",
                            pkt.len(),
                            parsed.is_some(),
                            addr.impostor(),
                            parsed.map_or(0, |v| packet::tcp_flags(pkt, &v)),
                            &pkt[..pkt.len().min(8)]
                        )
                    });
                }
                return send(&h, pkt, addr, &log);
            }
        };
        let now = Instant::now();
        let data = packet::payload(pkt, &v);
        if data.first() == Some(&0x16) && data.get(5) == Some(&0x01) {
            log.debug(|| {
                format!(
                    "TANI CH {}:{} yük={} kayıt={:?} sni={:?} filtrede={}",
                    v.dst,
                    v.src_port,
                    data.len(),
                    tls::record_len(data),
                    tls::parse_sni(data).map(|s| s.0),
                    filter_ips.contains(&v.dst)
                )
            });
        }
        let mut r = reasm.lock().unwrap();
        // Tutulan bir ClientHello'nun devamı mı?
        if let Some(verdict) = r.feed(pkt, &v, *addr, now) {
            drop(r);
            match verdict {
                Verdict::Hold => log.debug(|| format!("TANI devam tutuldu {}:{} yük={}", v.dst, v.src_port, data.len())),
                Verdict::Release(pkts) => {
                    log.debug(|| format!("TANI Discord değil, {} segment bırakıldı", pkts.len()));
                    for (pk, a) in pkts {
                        send(&h, &pk, &a, &log);
                    }
                }
                Verdict::Discord { joined, addr, sni, sni_off, sni_len, mss } => {
                    let jv = packet::parse(&joined).expect("birleşik paket");
                    log.debug(|| format!("TLS {sni} desync (birleştirildi)"));
                    send_crafted(&h, &tls::desync(&joined, &jv, sni_off, sni_len, &p.tls, mss), &addr, &log);
                    stats.tls.fetch_add(1, Ordering::Relaxed);
                }
            }
            return;
        }
        match tls::parse_sni(data) {
            Some((sni, off)) if is_discord(&sni) => {
                drop(r);
                log.debug(|| format!("TLS {sni} desync"));
                send_crafted(&h, &tls::desync(pkt, &v, off, sni.len(), &p.tls, usize::MAX), addr, &log);
                stats.tls.fetch_add(1, Ordering::Relaxed);
            }
            // SNI bu segmentte yok ve kayıt devam ediyor: devamı bu filtrede yakalanacaksa tut.
            None if filter_ips.contains(&v.dst) && r.start(pkt, &v, *addr, now) => {
                log.debug(|| format!("TANI CH tutuldu {}:{} (SNI sonraki segmentte)", v.dst, v.src_port));
            }
            _ => {
                drop(r);
                send(&h, pkt, addr, &log);
            }
        }
    });
}
