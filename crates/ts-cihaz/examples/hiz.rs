//! Paket yolunun hızı (ağ, süreç yok): sargıdan geçen Mullvad paketi (uygulamaların bütün trafiği) ve tailnet NAT'ı.
//!   cargo run -p ts-cihaz --features aws-lc-rs --example hiz --release \
//!     --config 'profile.release.lto=true' --config 'profile.release.codegen-units=1'
//! 2026-12-25 (4 çekirdekli bulut makinesi): NAT ~7 ns/paket, sargının Mullvad paketine eklediği ~7 ns.
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use std::hint::black_box;
use std::io;
use std::time::{Duration, Instant};
use ts_cihaz::motor::{Motor, MotorAyar};
use ts_cihaz::nat::{self, Adresler};

const TOPLU: usize = 64;
const TUR: usize = 5;
const M4: [u8; 4] = [10, 64, 0, 7];
const T4: [u8; 4] = [100, 101, 102, 103];

fn tcp4(src: [u8; 4], dst: [u8; 4], uz: usize) -> Vec<u8> {
    let mut p = vec![0u8; uz];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(uz as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[32] = 0x50; // TCP başlığı 20 bayt
    p[33] = 0x10; // ACK
    p
}

struct Bos;
impl IpSend for Bos {
    async fn send(&mut self, _: Packet<Ip>) -> io::Result<()> {
        Ok(())
    }
}

/// `f` bir çağrıda `adet` paket işler; en iyi turun paket başına süresi (ns).
fn olc(ad: &str, adet: usize, mut f: impl FnMut()) {
    let mut en_iyi = f64::MAX;
    for _ in 0..TUR {
        let (t0, mut n) = (Instant::now(), 0usize);
        while t0.elapsed() < Duration::from_millis(400) {
            for _ in 0..256 {
                f();
            }
            n += 256 * adet;
        }
        en_iyi = en_iyi.min(t0.elapsed().as_nanos() as f64 / n as f64);
    }
    println!("{ad:<34} {en_iyi:7.2} ns/paket");
}

fn main() {
    let a = Adresler { mullvad4: Some(M4), mullvad6: None, ts4: Some(T4), ts6: None, ic_sinir: nat::MTU };
    let taban = tcp4(M4, [100, 64, 0, 1], 1280);
    let mut p = taban.clone();
    olc("NAT giden (TCP, 1280)", 1, || {
        p[12..16].copy_from_slice(&M4);
        assert!(nat::giden(black_box(&mut p), black_box(&a)));
    });
    let mut p = tcp4([100, 64, 0, 1], T4, 1280);
    olc("NAT gelen (TCP, 1280)", 1, || {
        p[16..20].copy_from_slice(&T4);
        assert!(nat::gelen(black_box(&mut p), black_box(&a), false));
    });

    // Sargının tamamı: Mullvad'a giden sıradan paket (motor kurulu, uykuda).
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio");
    rt.block_on(async {
        let dizin = std::env::temp_dir().join(format!("ts-cihaz-hiz-{}", std::process::id()));
        std::fs::create_dir_all(&dizin).expect("dizin");
        for (ad, motor) in [("sargı, motorsuz (karşılaştırma)", false), ("sargı, Mullvad paketi", true)] {
            let m = motor.then(|| {
                Motor::yeni(MotorAyar {
                    motor_yolu: "/yok/ts-motor".into(),
                    dizin: dizin.clone(),
                    ad: "hiz".into(),
                    kontrol: String::new(),
                    bosta: Duration::from_secs(60),
                    hep_acik: false,
                    tunel_bekleme: Duration::from_secs(30),
                    gelen_kapali: true,
                    takmalar: vec![],
                    ortam: vec![],
                })
            });
            let disari = tcp4(M4, [1, 1, 1, 1], 1280);
            let mut paketler: Vec<Packet<Ip>> =
                (0..TOPLU).map(|_| Packet::copy_from(&disari[..]).try_into_ip().unwrap_or_else(|_| panic!("paket"))).collect();
            let (_tx, mut sag) = ts_cihaz::sargi::sar_ile(m.clone(), Bos, Kaynak::default(), Bos, Some(M4.into()), None);
            let mut havuz = PacketBufPool::new(1);
            let mut en_iyi = f64::MAX;
            for _ in 0..TUR {
                let (t0, mut n) = (Instant::now(), 0usize);
                while t0.elapsed() < Duration::from_millis(400) {
                    for _ in 0..64 {
                        KUYRUK.with_borrow_mut(|k| k.append(&mut paketler));
                        paketler.extend(black_box(sag.recv(&mut havuz).await.expect("recv")));
                    }
                    n += 64 * TOPLU;
                }
                en_iyi = en_iyi.min(t0.elapsed().as_nanos() as f64 / n as f64);
            }
            assert_eq!(paketler.len(), TOPLU, "sargı paket düşürdü");
            println!("{ad:<34} {en_iyi:7.2} ns/paket");
            if let Some(m) = m {
                m.kapat();
            }
        }
        let _ = std::fs::remove_dir_all(&dizin);
    });
}

thread_local! {
    static KUYRUK: std::cell::RefCell<Vec<Packet<Ip>>> = const { std::cell::RefCell::new(Vec::new()) };
}
/// Paketleri iş parçacığının kuyruğundan alan kaynak (sargı kaynağı sahiplendiği için dışarıdan beslenir).
#[derive(Default)]
struct Kaynak(Vec<Packet<Ip>>);
impl IpRecv for Kaynak {
    async fn recv<'a>(&'a mut self, _: &mut PacketBufPool) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        KUYRUK.with_borrow_mut(|k| self.0.append(k));
        Ok(self.0.drain(..))
    }
    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(1280)
    }
}
