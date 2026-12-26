//! Sargı: sahte TUN ile. Motor yokken saydam; motorla tailnet paketi motora, bizim adımıza DNS sorgusu
//! yerel cevaba (uygulamaya), gerisi aynen Mullvad'a.
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use std::io;
use std::time::Duration;
use tokio::sync::mpsc;
use ts_cihaz::motor::{Motor, MotorAyar};
use zerocopy::IntoBytes;

struct Kaynak(mpsc::Receiver<Vec<u8>>);

impl IpRecv for Kaynak {
    async fn recv<'a>(&'a mut self, _pool: &mut PacketBufPool) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let v = self.0.recv().await.ok_or_else(|| io::Error::other("bitti"))?;
        Ok(Packet::copy_from(&v[..]).try_into_ip().ok().into_iter())
    }
    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(1380)
    }
}

/// Uygulamaların TUN'u: motorun paketleri buraya.
struct Hedef(mpsc::UnboundedSender<Vec<u8>>);

impl IpSend for Hedef {
    async fn send(&mut self, p: Packet<Ip>) -> io::Result<()> {
        let _ = self.0.send(p.as_bytes().to_vec());
        Ok(())
    }
}

/// Mullvad'ın gönderim ucu: bilerek `Clone` değil (Android'de özel VPN'li `TunTx` de değil).
struct Mullvad(mpsc::UnboundedSender<Vec<u8>>);

impl IpSend for Mullvad {
    async fn send(&mut self, p: Packet<Ip>) -> io::Result<()> {
        let _ = self.0.send(p.as_bytes().to_vec());
        Ok(())
    }
}

const M4: [u8; 4] = [10, 64, 0, 7];

fn ipv4_udp(dst: [u8; 4], dport: u16, yuk: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 28 + yuk.len()];
    p[0] = 0x45;
    let uz = p.len() as u16;
    p[2..4].copy_from_slice(&uz.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&M4);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&40000u16.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + yuk.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(yuk);
    let mut s = 0u32;
    for c in p[..20].chunks(2) {
        s += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    p[10..12].copy_from_slice(&(!(s as u16)).to_be_bytes());
    p
}

fn sorgu(ad: &str) -> Vec<u8> {
    let mut d = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for parca in ad.split('.') {
        d.push(parca.len() as u8);
        d.extend_from_slice(parca.as_bytes());
    }
    d.extend_from_slice(&[0, 0, 1, 0, 1]);
    d
}

async fn al(rx: &mut mpsc::Receiver<Vec<u8>>, sar: &mut impl IpRecv) -> Option<Vec<u8>> {
    let _ = rx;
    let mut pool = PacketBufPool::new(16);
    tokio::time::timeout(Duration::from_millis(300), async { sar.recv(&mut pool).await.ok().and_then(|mut i| i.next()).map(|p| p.as_bytes().to_vec()) })
        .await
        .ok()
        .flatten()
}

#[tokio::test]
async fn motorsuz_saydam() {
    let (ktx, krx) = mpsc::channel(8);
    let (htx, _hrx) = mpsc::unbounded_channel();
    let (mtx, mut mrx) = mpsc::unbounded_channel();
    let (mut tx, mut rx) = ts_cihaz::sargi::sar_ile(None, Mullvad(mtx), Kaynak(krx), Hedef(htx), Some(M4.into()), None);
    let tailnet = ipv4_udp([100, 64, 0, 1], 9, b"x");
    ktx.send(tailnet.clone()).await.unwrap();
    let mut bos = mpsc::channel(1).1;
    assert_eq!(al(&mut bos, &mut rx).await, Some(tailnet.clone()));
    // Mullvad'dan gelen, Mullvad'ın kendi ucundan geçer.
    tx.send(Packet::copy_from(&tailnet[..]).try_into_ip().unwrap()).await.unwrap();
    assert_eq!(mrx.try_recv().unwrap(), tailnet);
}

#[tokio::test]
async fn siniflandirma_ve_yerel_dns() {
    let d = std::env::temp_dir().join(format!("ts-cihaz-sargi-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    // Diskteki son eş listesi (oturum yok: tailnet paketi süreç açmadan düşer).
    std::fs::write(
        d.join("adlar.json"),
        r#"{"ip4":"100.64.0.2","ip6":null,"dns":"telefon.tail.test","sonek":"tail.test","esler":[{"ad":"sunucu","dns":"sunucu.tail.test","ip4":"100.64.0.1","ip6":null,"cevrimici":true}]}"#,
    )
    .unwrap();
    let m = Motor::yeni(MotorAyar {
        motor_yolu: "/yok/ts-motor".into(),
        dizin: d.clone(),
        ad: "telefon".into(),
        kontrol: String::new(),
        bosta: Duration::from_secs(60),
        hep_acik: false,
        tunel_bekleme: Duration::from_secs(30),
        gelen_kapali: true,
        takmalar: vec![("ic.ornek.example".into(), "sunucu".into())],
        ortam: vec![],
    });
    let (ktx, krx) = mpsc::channel(8);
    let (htx, mut hrx) = mpsc::unbounded_channel();
    let (mtx, mut mrx) = mpsc::unbounded_channel();
    let (_tx, mut rx) = ts_cihaz::sargi::sar_ile(Some(m.clone()), Mullvad(mtx), Kaynak(krx), Hedef(htx), Some(M4.into()), None);
    let mut bos = mpsc::channel(1).1;

    // Tailnet dışı: aynen Mullvad'a.
    let disari = ipv4_udp([1, 1, 1, 1], 443, b"quic");
    ktx.send(disari.clone()).await.unwrap();
    assert_eq!(al(&mut bos, &mut rx).await, Some(disari));

    // Tailnet: motora (oturum yok → düşer), Mullvad'a gitmez.
    ktx.send(ipv4_udp([100, 64, 0, 1], 9, b"x")).await.unwrap();
    assert_eq!(al(&mut bos, &mut rx).await, None);

    // Bizim adımız: yerel cevap uygulamaya, Mullvad'a gitmez.
    ktx.send(ipv4_udp([10, 64, 0, 1], 53, &sorgu("fluxer.ic.ornek.example"))).await.unwrap();
    assert_eq!(al(&mut bos, &mut rx).await, None);
    let c = tokio::time::timeout(Duration::from_secs(1), hrx.recv()).await.unwrap().unwrap();
    assert_eq!(c[12..16], [10, 64, 0, 1]);
    assert_eq!(c[16..20], M4);
    assert_eq!(c[c.len() - 4..], [100, 64, 0, 1]);

    // Başkasının adı: aynen Mullvad'ın çözücüsüne.
    let q = ipv4_udp([10, 64, 0, 1], 53, &sorgu("example.com"));
    ktx.send(q.clone()).await.unwrap();
    assert_eq!(al(&mut bos, &mut rx).await, Some(q));

    // Mullvad'ın içerik engelleyen çözücüsü (100.64.0.0/26, tailnet aralığıyla çakışır): Mullvad'a gitmeli…
    let q = ipv4_udp([100, 64, 0, 63], 53, &sorgu("example.com"));
    ktx.send(q.clone()).await.unwrap();
    assert_eq!(al(&mut bos, &mut rx).await, Some(q), "engelleyici DNS'e giden sorgu yutuldu");
    let mut q = ipv4_udp([100, 64, 0, 63], 53, b"tcp gibi");
    q[9] = 6;
    ktx.send(q.clone()).await.unwrap();
    assert_eq!(al(&mut bos, &mut rx).await, Some(q), "TCP/53 yutuldu");
    // … bizim adımız yine yerelde cevaplanmalı …
    ktx.send(ipv4_udp([100, 64, 0, 63], 53, &sorgu("sunucu.tail.test"))).await.unwrap();
    assert_eq!(al(&mut bos, &mut rx).await, None);
    let c = tokio::time::timeout(Duration::from_secs(1), hrx.recv()).await.unwrap().unwrap();
    assert_eq!(c[12..16], [100, 64, 0, 63]);
    // … ama o adres bir eşin (ya da bizim) adresiyse eşe gider, Mullvad'a sızmaz. 53 dışı port da öyle.
    for (adres, port) in [([100, 64, 0, 1], 53), ([100, 64, 0, 2], 53), ([100, 64, 0, 63], 80), ([100, 64, 0, 64], 53)] {
        ktx.send(ipv4_udp(adres, port, &sorgu("example.com"))).await.unwrap();
        assert_eq!(al(&mut bos, &mut rx).await, None, "{adres:?}:{port} Mullvad'a sızdı");
    }

    assert!(mrx.try_recv().is_err(), "motorun paketi Mullvad'ın ucuna yazıldı");
    m.kapat();
    let _ = std::fs::remove_dir_all(&d);
}

/// Uygulama TUN'una yazmada geçici bir hata (ör. ENOBUFS) yazan görevi bitirmemeli.
struct IlkiHatali(mpsc::UnboundedSender<Vec<u8>>, bool);

impl IpSend for IlkiHatali {
    async fn send(&mut self, p: Packet<Ip>) -> io::Result<()> {
        if !std::mem::replace(&mut self.1, true) {
            return Err(io::Error::other("geçici"));
        }
        let _ = self.0.send(p.as_bytes().to_vec());
        Ok(())
    }
}

#[tokio::test]
async fn gecici_yazma_hatasi() {
    let d = std::env::temp_dir().join(format!("ts-cihaz-yazma-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("adlar.json"), r#"{"ip4":"100.64.0.2","ip6":null,"dns":"telefon.tail.test","sonek":"tail.test","esler":[]}"#).unwrap();
    let m = Motor::yeni(MotorAyar {
        motor_yolu: "/yok/ts-motor".into(),
        dizin: d.clone(),
        ad: "telefon".into(),
        kontrol: String::new(),
        bosta: Duration::from_secs(60),
        hep_acik: false,
        tunel_bekleme: Duration::from_secs(30),
        gelen_kapali: true,
        takmalar: vec![],
        ortam: vec![],
    });
    let (ktx, krx) = mpsc::channel(8);
    let (htx, mut hrx) = mpsc::unbounded_channel();
    let (mtx, _mrx) = mpsc::unbounded_channel();
    let (_tx, mut rx) = ts_cihaz::sargi::sar_ile(Some(m.clone()), Mullvad(mtx), Kaynak(krx), IlkiHatali(htx, false), Some(M4.into()), None);
    let mut bos = mpsc::channel(1).1;
    for _ in 0..2 {
        ktx.send(ipv4_udp([10, 64, 0, 1], 53, &sorgu("yok.tail.test"))).await.unwrap();
        assert_eq!(al(&mut bos, &mut rx).await, None);
    }
    let c = tokio::time::timeout(Duration::from_secs(1), hrx.recv()).await;
    assert!(matches!(c, Ok(Some(_))), "ilk hatadan sonra uygulamaya hiç yazılmadı");
    m.kapat();
    let _ = std::fs::remove_dir_all(&d);
}
