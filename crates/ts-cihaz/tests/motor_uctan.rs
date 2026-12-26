//! Uçtan uca: iki Motor (telefon, sunucu), gerçek ts-motor süreçleri ve gerçek kontrol sunucusu (headscale).
//! go/ts-motor/uctan.sh kurar ve çalıştırır. Ortam: TS_MOTOR, TS_KONTROL, TS_ANAHTAR.
use gotatun::packet::{Ip, Packet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use ts_cihaz::motor::{Durum, Motor, MotorAyar};
use zerocopy::IntoBytes;

const TEL_IC: [u8; 4] = [10, 64, 0, 3];
const SUN_IC: [u8; 4] = [10, 64, 0, 2];

fn ortam(ad: &str) -> Option<String> {
    std::env::var(ad).ok().filter(|v| !v.is_empty())
}

fn ayar(ad: &str, dizin: std::path::PathBuf, bosta: Duration) -> MotorAyar {
    MotorAyar {
        motor_yolu: ortam("TS_MOTOR").unwrap().into(),
        dizin,
        ad: ad.into(),
        kontrol: ortam("TS_KONTROL").unwrap(),
        bosta,
        hep_acik: ad == "rs-sunucu",
        tunel_bekleme: Duration::from_secs(30),
        gelen_kapali: ad == "rs-telefon",
        takmalar: vec![("ic.ornek.example".into(), "rs-sunucu".into())],
        ortam: vec![("TS_DEBUG_USE_DERP_HTTP".into(), "1".into())],
    }
}

fn toplam(b: &[u8]) -> u16 {
    let mut s = 0u32;
    for c in b.chunks(2) {
        s += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn icmp(src: [u8; 4], dst: [u8; 4], tur: u8, sira: u16) -> Vec<u8> {
    let mut p = vec![0u8; 20 + 16];
    p[0] = 0x45;
    let uz = p.len() as u16;
    p[2..4].copy_from_slice(&uz.to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    let s = toplam(&p[..20]);
    p[10..12].copy_from_slice(&s.to_be_bytes());
    p[20] = tur;
    p[24..26].copy_from_slice(&0x7e57u16.to_be_bytes());
    p[26..28].copy_from_slice(&sira.to_be_bytes());
    p[28..].copy_from_slice(b"ts-cihaz");
    let s = toplam(&p[20..]);
    p[22..24].copy_from_slice(&s.to_be_bytes());
    p
}

/// Sunucu tarafı "uygulama": ICMP echo isteklerine cevap verir.
fn yankici(m: Arc<Motor>, mut rx: mpsc::Receiver<Packet<Ip>>) {
    tokio::spawn(async move {
        while let Some(p) = rx.recv().await {
            let b = p.as_bytes();
            if b.len() >= 28 && b[9] == 1 && b[20] == 8 {
                let mut cevap = icmp(SUN_IC, b[12..16].try_into().unwrap(), 0, u16::from_be_bytes([b[26], b[27]]));
                m.giden(&mut cevap);
            }
        }
    });
}

async fn ping(m: &Motor, rx: &mut mpsc::Receiver<Packet<Ip>>, hedef: [u8; 4], sira: u16, sure: Duration) -> Option<Duration> {
    let t0 = Instant::now();
    let son = t0 + sure;
    let mut gonderildi = Instant::now() - Duration::from_secs(10);
    while Instant::now() < son {
        // Uyanma sırasında ilk paket kuyrukta bekler; yine de saniyede bir yeniden gönder (uygulama gibi).
        if gonderildi.elapsed() >= Duration::from_secs(1) {
            m.giden(&mut icmp(TEL_IC, hedef, 8, sira));
            gonderildi = Instant::now();
        }
        if let Ok(Some(p)) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
            let b = p.as_bytes();
            if b.len() >= 28 && b[9] == 1 && b[20] == 0 && u16::from_be_bytes([b[26], b[27]]) == sira {
                assert_eq!(b[16..20], TEL_IC, "dönüş NAT'ı");
                return Some(t0.elapsed());
            }
        }
    }
    None
}

async fn durum_bekle(m: &Motor, d: Durum, sure: Duration) -> bool {
    let son = Instant::now() + sure;
    while Instant::now() < son {
        if m.durum() == d {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn istege_bagli_uctan_uca() {
    let (Some(_), Some(_), Some(anahtar)) = (ortam("TS_MOTOR"), ortam("TS_KONTROL"), ortam("TS_ANAHTAR")) else {
        eprintln!("atlandı: TS_MOTOR/TS_KONTROL/TS_ANAHTAR yok (go/ts-motor/uctan.sh ile çalıştır)");
        return;
    };
    let kok = std::env::temp_dir().join(format!("ts-cihaz-uctan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&kok);

    // Sunucu: hep açık.
    // Sunucu: hep açık (boşta süresi kısa olsa da kapanmaz).
    let sun = Motor::yeni(ayar("rs-sunucu", kok.join("sunucu"), Duration::from_secs(3)));
    let (stx, srx) = mpsc::channel(1024);
    sun.tunel(Some(SUN_IC), None, stx);
    yankici(sun.clone(), srx);
    let c = sun.giris(anahtar.clone()).await.expect("sunucu girişi");
    eprintln!("sunucu: {c}");
    let sun_ip = sun.bilgi().ip4.unwrap().octets();

    // Telefon: 3 sn boşta kalınca kapanır.
    let tel = Motor::yeni(ayar("rs-telefon", kok.join("telefon"), Duration::from_secs(3)));
    let (ttx, mut trx) = mpsc::channel(1024);
    tel.tunel(Some(TEL_IC), None, ttx);
    assert!(!tel.oturum());
    // Oturumsuz: tailnet paketi süreç açmaz.
    tel.giden(&mut icmp(TEL_IC, sun_ip, 8, 1));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(tel.durum(), Durum::Uyku);

    let c = tel.giris(anahtar).await.expect("telefon girişi");
    eprintln!("telefon: {c}");
    assert!(tel.oturum());
    let rtt = ping(&tel, &mut trx, sun_ip, 2, Duration::from_secs(15)).await.expect("ilk ping");
    eprintln!("ilk ping (oturum açıkken): {rtt:?}");

    // DNS tablosu: eş adı ve takma son ek.
    let adlar = tel.adlar();
    let sun_dns = sun.bilgi().dns;
    assert!(matches!(adlar.bul(&sun_dns), Some(ts_cihaz::dns::Bulgu::Var(k)) if k.v4 == Some(sun_ip)), "{sun_dns}");
    assert!(matches!(adlar.bul("fluxer.ic.ornek.example"), Some(ts_cihaz::dns::Bulgu::Var(k)) if k.v4 == Some(sun_ip)));

    // Mullvad yeniden bağlanıyor: süreç donar; tünel aynı adresle dönünce aynı süreç yeniden açılmadan sürer.
    let acilis = tel.bilgi().acilis_sayisi;
    tel.tunel_kapaniyor();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    tel.giden(&mut icmp(TEL_IC, sun_ip, 8, 50));
    let sessiz = tokio::time::timeout(Duration::from_millis(500), trx.recv()).await;
    assert!(sessiz.is_err(), "tünel yokken tailnet'ten cevap geldi");
    let (ttx, yeni_trx) = mpsc::channel(1024);
    trx = yeni_trx;
    tel.tunel(Some(TEL_IC), None, ttx);
    let t = ping(&tel, &mut trx, sun_ip, 51, Duration::from_secs(15)).await.expect("yeniden bağlanma pingi");
    eprintln!("tünel döndükten sonra ilk cevap: {t:?}");
    assert_eq!(tel.bilgi().acilis_sayisi, acilis, "süreç yeniden açıldı");

    // Boşta → uyku.
    assert!(durum_bekle(&tel, Durum::Uyku, Duration::from_secs(10)).await, "boşta kapanmadı");
    eprintln!("boşta kapandı (3 sn)");

    // Uyku → ilk paketle uyanma, birkaç kez.
    for i in 0..3u16 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(tel.durum(), Durum::Uyku);
        let t = ping(&tel, &mut trx, sun_ip, 100 + i, Duration::from_secs(20)).await.expect("uyanma pingi");
        let b = tel.bilgi();
        eprintln!("uyanma {}: ilk cevap {t:?} (süreç açılışı {:?}, toplam açılış {})", i + 1, b.son_acilis.unwrap(), b.acilis_sayisi);
        assert!(durum_bekle(&tel, Durum::Uyku, Duration::from_secs(10)).await);
    }

    // Kalıcı ad tablosu: yeni Motor (servis yeniden başlatması) uykudayken de adları bilir.
    let tel2 = Motor::yeni(ayar("rs-telefon", kok.join("telefon"), Duration::from_secs(3)));
    assert!(tel2.oturum());
    assert!(matches!(tel2.adlar().bul(&sun_dns), Some(ts_cihaz::dns::Bulgu::Var(_))));
    tel2.kapat();

    // Çıkış: oturum gider, paket süreç açmaz.
    tel.cikis().await.unwrap();
    assert!(!tel.oturum());
    tel.giden(&mut icmp(TEL_IC, sun_ip, 8, 999));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(tel.durum(), Durum::Uyku);
    assert!(!kok.join("telefon/tailscaled.state").exists());

    // Sunucu hep açık: telefon testleri boyunca (≫ 3 sn boşta) hiç kapanmadı.
    assert_eq!(sun.durum(), Durum::Acik, "hep açık sunucu kapanmış");
    assert_eq!(sun.bilgi().acilis_sayisi, 1);
    // Servis yeniden başlaması: yeni motor Mullvad tünelini bekler, sonra paket beklemeden kendiliğinden açılır.
    sun.kapat();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let sun2 = Motor::yeni(ayar("rs-sunucu", kok.join("sunucu"), Duration::from_secs(3)));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(sun2.durum(), Durum::Uyku, "tünel yokken açıldı");
    sun2.tunel(Some(SUN_IC), None, mpsc::channel(1024).0);
    assert!(durum_bekle(&sun2, Durum::Acik, Duration::from_secs(20)).await, "hep açık sunucu kendiliğinden açılmadı");
    eprintln!("hep açık sunucu yeniden başlatmada kendiliğinden açıldı ({:?})", sun2.bilgi().son_acilis.unwrap());
    sun2.kapat();

    tel.kapat();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = std::fs::remove_dir_all(&kok);
}

const TEL_IC6: [u8; 16] = [0xfc, 0, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0x01, 0, 0, 0, 0, 0, 0, 0, 3];
const SUN_IC6: [u8; 16] = [0xfc, 0, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0x01, 0, 0, 0, 0, 0, 0, 0, 2];

fn icmp6(src: [u8; 16], dst: [u8; 16], tur: u8, sira: u16) -> Vec<u8> {
    let veri = b"ts-cihaz";
    let mut p = vec![0u8; 40 + 8 + veri.len()];
    p[0] = 0x60;
    let uz = (8 + veri.len()) as u16;
    p[4..6].copy_from_slice(&uz.to_be_bytes());
    p[6] = 58;
    p[7] = 64;
    p[8..24].copy_from_slice(&src);
    p[24..40].copy_from_slice(&dst);
    p[40] = tur;
    p[44..46].copy_from_slice(&0x7e57u16.to_be_bytes());
    p[46..48].copy_from_slice(&sira.to_be_bytes());
    p[48..].copy_from_slice(veri);
    let mut sozde = Vec::new();
    sozde.extend_from_slice(&src);
    sozde.extend_from_slice(&dst);
    sozde.extend_from_slice(&u32::from(uz).to_be_bytes());
    sozde.extend_from_slice(&[0, 0, 0, 58]);
    sozde.extend_from_slice(&p[40..]);
    let s = toplam(&sozde);
    p[42..44].copy_from_slice(&s.to_be_bytes());
    p
}

/// Sunucu tarafı "uygulama" (IPv6): kendi Mullvad adresine gelen echo isteklerine cevap verir.
fn yankici6(m: Arc<Motor>, mut rx: mpsc::Receiver<Packet<Ip>>) {
    tokio::spawn(async move {
        while let Some(p) = rx.recv().await {
            let b = p.as_bytes();
            if b.len() >= 48 && b[0] >> 4 == 6 && b[6] == 58 && b[40] == 128 {
                assert_eq!(b[24..40], SUN_IC6, "gelen NAT'ı");
                let mut cevap = icmp6(SUN_IC6, b[8..24].try_into().unwrap(), 129, u16::from_be_bytes([b[46], b[47]]));
                m.giden(&mut cevap);
            }
        }
    });
}

async fn ping6(m: &Motor, rx: &mut mpsc::Receiver<Packet<Ip>>, hedef: [u8; 16], sira: u16, sure: Duration) -> Option<Duration> {
    let t0 = Instant::now();
    let son = t0 + sure;
    let mut gonderildi = Instant::now() - Duration::from_secs(10);
    while Instant::now() < son {
        if gonderildi.elapsed() >= Duration::from_secs(1) {
            m.giden(&mut icmp6(TEL_IC6, hedef, 128, sira));
            gonderildi = Instant::now();
        }
        if let Ok(Some(p)) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
            let b = p.as_bytes();
            if b.len() >= 48 && b[0] >> 4 == 6 && b[40] == 129 && u16::from_be_bytes([b[46], b[47]]) == sira {
                assert_eq!(b[24..40], TEL_IC6, "dönüş NAT'ı");
                return Some(t0.elapsed());
            }
        }
    }
    None
}

/// Tailnet IPv6 (fd7a:115c:a1e0::/48): Mullvad tünelinin IPv6 adresi olan iki cihaz arasında taşınır.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_uctan_uca() {
    let (Some(_), Some(_), Some(anahtar)) = (ortam("TS_MOTOR"), ortam("TS_KONTROL"), ortam("TS_ANAHTAR")) else {
        eprintln!("atlandı: TS_MOTOR/TS_KONTROL/TS_ANAHTAR yok (go/ts-motor/uctan.sh ile çalıştır)");
        return;
    };
    let kok = std::env::temp_dir().join(format!("ts-cihaz-uctan6-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&kok);
    let mut a = ayar("rs6-sunucu", kok.join("sunucu"), Duration::from_secs(3));
    a.hep_acik = true;
    let sun = Motor::yeni(a);
    let (stx, srx) = mpsc::channel(1024);
    sun.tunel(Some(SUN_IC), Some(SUN_IC6), stx);
    yankici6(sun.clone(), srx);
    sun.giris(anahtar.clone()).await.expect("sunucu girişi");
    let sun_ip6 = sun.bilgi().ip6.expect("sunucunun tailnet IPv6'sı").octets();

    let tel = Motor::yeni(ayar("rs6-telefon", kok.join("telefon"), Duration::from_secs(3)));
    let (ttx, mut trx) = mpsc::channel(1024);
    tel.tunel(Some(TEL_IC), Some(TEL_IC6), ttx);
    tel.giris(anahtar).await.expect("telefon girişi");
    let rtt = ping6(&tel, &mut trx, sun_ip6, 1, Duration::from_secs(15)).await.expect("IPv6 ping");
    eprintln!("IPv6 ilk ping: {rtt:?}");

    // Uyku → IPv6 paketiyle uyanma.
    assert!(durum_bekle(&tel, Durum::Uyku, Duration::from_secs(10)).await, "boşta kapanmadı");
    let t = ping6(&tel, &mut trx, sun_ip6, 2, Duration::from_secs(20)).await.expect("IPv6 uyanma pingi");
    eprintln!("IPv6 uyanma: ilk cevap {t:?}");

    tel.kapat();
    sun.kapat();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = std::fs::remove_dir_all(&kok);
}

fn ipv4_df(src: [u8; 4], dst: [u8; 4], proto: u8, tasima: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 20 + tasima.len()];
    p[0] = 0x45;
    let uz = p.len() as u16;
    p[2..4].copy_from_slice(&uz.to_be_bytes());
    p[6] = 0x40; // DF
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    let s = toplam(&p[..20]);
    p[10..12].copy_from_slice(&s.to_be_bytes());
    p[20..].copy_from_slice(tasima);
    p
}

/// `toplam_uz` baytlık (IP dahil) UDP; sağlama toplamı 0 (IPv4'te isteğe bağlı). `sira` yükün başında.
fn udp_df(src: [u8; 4], dst: [u8; 4], toplam_uz: usize, sira: u16) -> Vec<u8> {
    let mut t = vec![0x5au8; toplam_uz - 20];
    t[0..2].copy_from_slice(&40000u16.to_be_bytes());
    t[2..4].copy_from_slice(&9u16.to_be_bytes());
    let n = t.len() as u16;
    t[4..6].copy_from_slice(&n.to_be_bytes());
    t[8..10].copy_from_slice(&sira.to_be_bytes());
    ipv4_df(src, dst, 17, &t)
}

fn tcp_syn(src: [u8; 4], dst: [u8; 4], mss: u16) -> Vec<u8> {
    let mut t = vec![0u8; 24];
    t[0..2].copy_from_slice(&40001u16.to_be_bytes());
    t[2..4].copy_from_slice(&22u16.to_be_bytes());
    t[12] = 6 << 4;
    t[13] = 0x02;
    t[20..24].copy_from_slice(&[2, 4, (mss >> 8) as u8, mss as u8]);
    ipv4_df(src, dst, 6, &t)
}

/// Mullvad tünelinde dış paket bölünmesi (docs/2026-11-30-tailnet-mtu-bolunme-raporu.md): yol MTU'su 1280 ve
/// IP parçaları düşüyor. uctan.sh MTU_DENEME=1 ile kurar (loopback MTU 1280 + parçaları düşüren nft kuralı).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtu_uctan_uca() {
    let (Some(_), Some(_), Some(anahtar), Some(yol_mtu)) =
        (ortam("TS_MOTOR"), ortam("TS_KONTROL"), ortam("TS_ANAHTAR"), ortam("TS_YOL_MTU"))
    else {
        eprintln!("atlandı: TS_YOL_MTU yok (MTU_DENEME=1 go/ts-motor/uctan.sh ile çalıştır)");
        return;
    };
    let yol_mtu: u16 = yol_mtu.parse().unwrap();
    let kok = std::env::temp_dir().join(format!("ts-cihaz-mtu-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&kok);

    let mut a = ayar("rsm-sunucu", kok.join("sunucu"), Duration::from_secs(3));
    a.hep_acik = true;
    let sun = Motor::yeni(a);
    sun.mtu(yol_mtu);
    let (stx, mut srx) = mpsc::channel(1024);
    sun.tunel(Some(SUN_IC), None, stx);
    sun.giris(anahtar.clone()).await.expect("sunucu girişi");
    let sun_ip = sun.bilgi().ip4.unwrap().octets();

    let mut a = ayar("rsm-telefon", kok.join("telefon"), Duration::from_secs(3));
    a.hep_acik = true;
    let tel = Motor::yeni(a);
    tel.mtu(yol_mtu);
    let (ttx, mut trx) = mpsc::channel(1024);
    tel.tunel(Some(TEL_IC), None, ttx);
    tel.giris(anahtar).await.expect("telefon girişi");

    // Sunucunun "uygulaması": gelen UDP sıra numaraları ve SYN'lerdeki MSS.
    let (gtx, mut grx) = mpsc::unbounded_channel::<(u8, usize, u16)>();
    tokio::spawn(async move {
        while let Some(p) = srx.recv().await {
            let b = p.as_bytes();
            match b.get(9) {
                Some(17) if b.len() >= 30 => { let _ = gtx.send((17, b.len(), u16::from_be_bytes([b[28], b[29]]))); }
                Some(6) if b.len() >= 44 && b[33] & 0x02 != 0 && b[40] == 2 => {
                    let _ = gtx.send((6, b.len(), u16::from_be_bytes([b[42], b[43]])));
                }
                _ => {}
            }
        }
    });
    // Yol oturana kadar küçük paketler.
    let mut oturdu = false;
    for i in 0..100u16 {
        tel.giden(&mut udp_df(TEL_IC, sun_ip, 100, 60000 + i));
        if let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(200), grx.recv()).await {
            oturdu = true;
            break;
        }
    }
    assert!(oturdu, "küçük paket bile geçmedi");
    tokio::time::sleep(Duration::from_millis(500)).await;
    while grx.try_recv().is_ok() {}

    let topla = |grx: &mut mpsc::UnboundedReceiver<(u8, usize, u16)>| {
        let mut v = Vec::new();
        while let Ok(x) = grx.try_recv() {
            v.push(x);
        }
        v
    };

    // 1) SYN: MSS iç sınıra (yol MTU'su − 80 − 40) kısılmış olarak varır.
    tel.giden(&mut tcp_syn(TEL_IC, sun_ip, 1460));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mss = topla(&mut grx).into_iter().find(|x| x.0 == 6).map(|x| x.2).expect("SYN varmadı");
    eprintln!("yol MTU {yol_mtu}: sunucuya varan SYN'de MSS {mss}");
    assert!(mss + 40 + 80 <= yol_mtu, "MSS {mss} dış paketi böldürür");

    // 2) MSS'i dolduran segment boyunda (IP+TCP+MSS) DF'li paketler bölünmeden geçer.
    let dolu = usize::from(mss) + 40;
    for i in 0..20u16 {
        tel.giden(&mut udp_df(TEL_IC, sun_ip, dolu, i));
    }
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let n = topla(&mut grx).into_iter().filter(|x| x.0 == 17 && x.1 == dolu).count();
    eprintln!("{dolu} baytlık 20 paketten {n} vardı");
    assert!(n >= 18, "dolu segment boyu geçmiyor: {n}/20");

    // 3) Sınırı aşan DF'li paket: uygulamaya ICMP "frag needed" (MTU = iç sınır) döner, dışarı gitmez.
    while trx.try_recv().is_ok() {}
    tel.giden(&mut udp_df(TEL_IC, sun_ip, 1280, 5000));
    let p = tokio::time::timeout(Duration::from_secs(2), trx.recv()).await.expect("ICMP gelmedi").unwrap();
    let b = p.as_bytes();
    assert_eq!((b[9], b[20], b[21]), (1, 3, 4), "ICMP frag needed değil");
    assert_eq!(b[16..20], TEL_IC);
    let ic = u16::from_be_bytes([b[26], b[27]]);
    eprintln!("1280 baytlık DF paket: ICMP frag needed, MTU {ic}");
    assert_eq!(ic, mss + 40);

    // 4) Karşılaştırma (eski davranış): iç sınır 1280 (yol MTU'su bilinmiyormuş gibi) → dış paket yolun
    //    MTU'sunu aşar ve varmaz (bölünüp parçası düşer ya da gönderen yerelde reddeder). Denemenin geçerli
    //    olduğunu, yani yolun dolu Tailscale paketini taşımadığını kanıtlar.
    tel.mtu(1280 + 80);
    for i in 0..10u16 {
        tel.giden(&mut udp_df(TEL_IC, sun_ip, 1280, 7000 + i));
    }
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let n = topla(&mut grx).into_iter().filter(|x| x.0 == 17 && x.1 == 1280).count();
    eprintln!("karşılaştırma: iç sınır 1280 iken 1280 baytlık 10 paketten {n} vardı");
    assert_eq!(n, 0, "yol 1340 baytlık dış paketi taşıyor; deneme geçersiz");

    tel.kapat();
    sun.kapat();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = std::fs::remove_dir_all(&kok);
}
