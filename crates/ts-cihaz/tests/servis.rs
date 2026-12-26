//! Servis (Mullvad daemon'unun çağırdığı uç) ve süreç geneli motor, sahte ts-motor ile. Motor süreç geneli olduğu
//! için bu dosyada tek sınama var.
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;
use tokio::sync::mpsc;
use ts_cihaz::servis::{self, ServisAyar};

const SAHTE: &str = r#"#!/usr/bin/env bash
while [ $# -gt 0 ]; do
  case $1 in -dizin) D=$2 ;; -arayuz-ip) IP=$2 ;; -kontrol) K=$2 ;; esac
  shift
done
echo "$IP $K" >>"$D/basladi"
read -r yap
echo "$yap" >"$D/tailscaled.state"
echo '{"olay":"hazir","ip4":"100.64.0.2","dns":"telefon.tail.test","sonek":"tail.test","esler":[]}'
while :; do
  read -r -t 0.02 k; c=$?
  if [ $c = 0 ]; then case $k in *kapat*) exit 0 ;; esac
  elif [ $c -le 128 ]; then exit 0; fi
  printf . >>"$D/nabiz"
done
"#;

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

struct Hedef;

impl IpSend for Hedef {
    async fn send(&mut self, _: Packet<Ip>) -> io::Result<()> {
        Ok(())
    }
}

/// 10.64.0.7 → 10.64.0.1 boş IPv4 paketi (Mullvad'ın bağlantı denetimi gibi).
fn ping() -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[3] = 20;
    p[9] = 1;
    p[12..16].copy_from_slice(&[10, 64, 0, 7]);
    p[16..20].copy_from_slice(&[10, 64, 0, 1]);
    p
}

async fn atiyor(d: &Path) -> bool {
    let n = || std::fs::metadata(d.join("nabiz")).map(|m| m.len()).unwrap_or(0);
    let once = n();
    tokio::time::sleep(Duration::from_millis(150)).await;
    n() > once
}

#[tokio::test]
async fn oturum_yalniz_mullvad_bagliyken() {
    let kok = std::env::temp_dir().join(format!("ts-cihaz-servis-uc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&kok);
    let d = kok.join("tailscale");
    std::fs::create_dir_all(&d).unwrap();
    let motor_yolu = kok.join("motor");
    std::fs::write(&motor_yolu, SAHTE).unwrap();
    std::fs::set_permissions(&motor_yolu, std::fs::Permissions::from_mode(0o755)).unwrap();
    let a = ServisAyar { ayar_dizini: kok.clone(), motor_yolu, cihaz_adi: "telefon".into(), telefon: true };
    servis::acilis(&a).unwrap();

    // Mullvad bağlı değil: ret; süreç yok, ayar da yazılmaz.
    let c = servis::giris(&a, "tskey-auth-x", Some("https://hs.example")).await;
    assert_eq!(c, Err("Önce Mullvad'a bağlan".to_string()));
    assert!(!d.join("basladi").exists() && !d.join("ayar.json").exists());

    // Bağlı: kontrol sunucusu değişince motor yeniden kurulur ve açık tüneli devralır.
    let (ktx, krx) = mpsc::channel(8);
    let (_tx, mut rx) = ts_cihaz::sar(Hedef, Kaynak(krx), Hedef, Some([10, 64, 0, 7].into()), None);
    let _okuyan = tokio::spawn(async move {
        let mut pool = PacketBufPool::new(16);
        while rx.recv(&mut pool).await.is_ok() {}
    });
    ktx.send(ping()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    servis::giris(&a, "tskey-auth-x", Some("https://hs.example")).await.unwrap();
    assert_eq!(std::fs::read_to_string(d.join("basladi")).unwrap(), "10.64.0.7 https://hs.example\n");
    assert!(atiyor(&d).await);
    assert!(servis::durum(&a).starts_with("100.64.0.2 telefon.tail.test — açık, 0 eş, son açılış "), "{}", servis::durum(&a));

    // Mullvad tüneli indirmeden önce haber verir: sargı hâlâ duruyor ve okuyor olsa da süreç durur.
    ts_cihaz::tunel_kapaniyor();
    ktx.send(ping()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!atiyor(&d).await, "tünel inerken ts-motor çalışıyor");
    // Arayüzlerin ayrıştırdığı biçim (EvDurumu.kt, ev-durumu.ts): "<ip> <ad> — <hal>, N eş, <ek>".
    assert!(servis::durum(&a).starts_with("100.64.0.2 telefon.tail.test — uyku, 0 eş, Mullvad bağlı değil"), "{}", servis::durum(&a));

    assert!(servis::cikis(&a).await.unwrap().contains("silindi"));
    assert!(!d.join("tailscaled.state").exists());
    assert_eq!(servis::durum(&a), "oturum yok");
    ts_cihaz::durdur();
    let _ = std::fs::remove_dir_all(&kok);
}
