//! Mullvad tüneli ile ts-motor süreci: tünel yokken süreç ne başlar ne çalışır. Sahte motor (bash) her ~20 ms'de
//! `nabiz` dosyasına bir bayt yazar ve eşten paket gelmiş gibi sokete yollar: nabız duruyorsa süreç hiçbir şey
//! gönderemiyordur.
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use ts_cihaz::motor::{Durum, Motor, MotorAyar};
use ts_cihaz::sargi::{SarTx, sar_ile};

const SAHTE: &str = r#"#!/usr/bin/env bash
while [ $# -gt 0 ]; do
  case $1 in -dizin) D=$2 ;; -arayuz-ip) IP=$2 ;; esac
  shift
done
echo "${IP:-YOK}" >>"$D/basladi"
read -r yap
[ -e "$D/tailscaled.state" ] || echo "$yap" >"$D/tailscaled.state"
[ -e "$D/bozuk" ] && exit 1
[ -e "$D/yavas" ] || echo '{"olay":"hazir","ip4":"100.64.0.2","dns":"telefon.tail.test","sonek":"tail.test","esler":[]}'
while :; do
  read -r -t 0.02 k; c=$?
  if [ $c = 0 ]; then case $k in *kapat*) echo kapat >>"$D/bitti"; exit 0 ;; esac
  elif [ $c -le 128 ]; then exit 0; fi
  printf . >>"$D/nabiz"
  printf x >&3
done
"#;

const M4: [u8; 4] = [10, 64, 0, 7];
const BEKLEME: Duration = Duration::from_millis(600);

struct Dizin(PathBuf);

impl Dizin {
    /// `oturum`: cihaz anahtarı diskte (önceden oturum açılmış).
    fn yeni(oturum: bool) -> Dizin {
        static NO: AtomicU32 = AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!("ts-cihaz-tunel-{}-{}", std::process::id(), NO.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("motor"), SAHTE).unwrap();
        std::fs::set_permissions(d.join("motor"), std::fs::Permissions::from_mode(0o755)).unwrap();
        if oturum {
            std::fs::write(d.join("tailscaled.state"), "anahtar").unwrap();
        }
        Dizin(d)
    }
    fn ayar(&self) -> MotorAyar {
        MotorAyar {
            motor_yolu: self.0.join("motor"),
            dizin: self.0.clone(),
            ad: "telefon".into(),
            kontrol: String::new(),
            bosta: Duration::from_secs(60),
            hep_acik: false,
            tunel_bekleme: BEKLEME,
            gelen_kapali: true,
            takmalar: vec![],
            ortam: vec![],
        }
    }
    fn motor(&self) -> Arc<Motor> {
        Motor::yeni(self.ayar())
    }
    fn hep_acik(&self) -> Arc<Motor> {
        Motor::yeni(MotorAyar { hep_acik: true, ..self.ayar() })
    }
    /// Sürecin her başlayışında aldığı `-arayuz-ip`.
    fn basladi(&self) -> Vec<String> {
        std::fs::read_to_string(self.0.join("basladi")).unwrap_or_default().lines().map(String::from).collect()
    }
    fn anahtar_var(&self) -> bool {
        self.0.join("tailscaled.state").exists()
    }
    fn isaret(&self, ad: &str) {
        std::fs::write(self.0.join(ad), "").unwrap();
    }
}

impl Drop for Dizin {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn nabiz(d: &Path) -> u64 {
    std::fs::metadata(d.join("nabiz")).map(|m| m.len()).unwrap_or(0)
}

/// Süreç şu anda çalışıyor mu (150 ms içinde nabız ilerliyor mu)?
async fn atiyor(d: &Dizin) -> bool {
    let n = nabiz(&d.0);
    tokio::time::sleep(Duration::from_millis(150)).await;
    nabiz(&d.0) > n
}

async fn bekle(ne: &str, mut kosul: impl FnMut() -> bool) {
    let son = Instant::now() + Duration::from_secs(5);
    while !kosul() {
        assert!(Instant::now() < son, "olmadı: {ne}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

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

/// Mullvad'ın bir tüneli: GotaTun gibi sargının alıcı ucu ayrı görevde okunur.
struct Tunel {
    uygulama: mpsc::Sender<Vec<u8>>,
    tx: Option<SarTx<Hedef>>,
    okuyan: tokio::task::JoinHandle<()>,
}

impl Tunel {
    /// Cihaz kuruldu, TUN'dan henüz paket okunmadı.
    fn kur(m: &Arc<Motor>, ip: [u8; 4]) -> Tunel {
        let (uygulama, krx) = mpsc::channel(8);
        let (tx, mut rx) = sar_ile(Some(m.clone()), Hedef, Kaynak(krx), Hedef, Some(ip.into()), None);
        let okuyan = tokio::spawn(async move {
            let mut pool = PacketBufPool::new(16);
            while rx.recv(&mut pool).await.is_ok() {}
        });
        Tunel { uygulama, tx: Some(tx), okuyan }
    }
    /// Kurulu ve TUN'dan ilk paket okunmuş (Mullvad'ın bağlantı denetimi pingi).
    async fn bagli(m: &Arc<Motor>, ip: [u8; 4]) -> Tunel {
        let t = Tunel::kur(m, ip);
        t.paket(ip, [10, 64, 0, 1]).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        t
    }
    async fn paket(&self, kaynak: [u8; 4], hedef: [u8; 4]) {
        let mut p = vec![0u8; 29];
        p[0] = 0x45;
        p[3] = 29;
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&kaynak);
        p[16..20].copy_from_slice(&hedef);
        p[23] = 9;
        p[25] = 9;
        self.uygulama.send(p).await.unwrap();
    }
    /// Uygulamadan tailnet'e bir paket (motoru uyandırır).
    async fn tailnet(&self) {
        self.paket(M4, [100, 64, 0, 1]).await;
    }
    async fn gitti(mut self) {
        self.okuyan.abort();
        let _ = (&mut self.okuyan).await;
        self.tx = None;
    }
}

// --- 1. Tünel gidince ---

#[tokio::test]
async fn tunel_gidince_motor_durur() {
    let d = Dizin::yeni(true);
    let m = d.motor();
    let t = Tunel::bagli(&m, M4).await;
    t.tailnet().await;
    bekle("açılış", || m.durum() == Durum::Acik).await;
    assert!(atiyor(&d).await);

    t.gitti().await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!atiyor(&d).await, "tünel yokken ts-motor çalışıyor");
    // Bekleme dolunca süreç ve bellek de gider; oturum ve anahtar kalır.
    bekle("uyku", || m.durum() == Durum::Uyku).await;
    assert!(!atiyor(&d).await);
    assert!(m.oturum() && d.anahtar_var());
    assert_eq!(d.basladi(), ["10.64.0.7"], "tünel yokken yeniden başladı");

    // Mullvad dönünce ilk tailnet paketinde yine açılır.
    let t = Tunel::bagli(&m, M4).await;
    t.tailnet().await;
    bekle("yeniden açılış", || m.durum() == Durum::Acik).await;
    assert_eq!(d.basladi().len(), 2);
    m.kapat();
}

#[tokio::test]
async fn kisa_yeniden_baglanmada_ayni_surec_surer() {
    let d = Dizin::yeni(true);
    let m = d.motor();
    let mut t = Tunel::bagli(&m, M4).await;
    t.tailnet().await;
    bekle("açılış", || m.durum() == Durum::Acik).await;
    for _ in 0..3 {
        t.gitti().await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!atiyor(&d).await, "tünel yokken ts-motor çalışıyor");
        t = Tunel::bagli(&m, M4).await;
        assert!(atiyor(&d).await, "tünel dönünce süreç sürmedi");
    }
    // Bekleme süresi, dönüşten sonra eski kesintiden saymaz.
    tokio::time::sleep(BEKLEME * 2).await;
    assert!(atiyor(&d).await);
    assert_eq!(m.bilgi().acilis_sayisi, 1);
    assert_eq!(d.basladi().len(), 1);
    m.kapat();
}

/// GotaTun eski cihazı arka planda bırakabilir: yeni tünel kurulduktan sonra gelen "eski gitti" yenisini durdurmaz.
#[tokio::test]
async fn eski_sarginin_gec_birakilmasi_yeniyi_durdurmaz() {
    let d = Dizin::yeni(true);
    let m = d.motor();
    let eski = Tunel::bagli(&m, M4).await;
    let yeni = Tunel::bagli(&m, M4).await;
    yeni.tailnet().await;
    bekle("açılış", || m.durum() == Durum::Acik).await;
    eski.gitti().await;
    assert!(atiyor(&d).await);
    yeni.gitti().await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!atiyor(&d).await);
    m.kapat();
}

/// Cihaz kuruldu ama TUN'dan paket gelmedi (Android yolları daha kurmamış olabilir): süreç daha çözülmez.
#[tokio::test]
async fn ilk_tun_paketine_kadar_donuk_kalir() {
    let d = Dizin::yeni(true);
    let m = d.motor();
    let t = Tunel::bagli(&m, M4).await;
    t.tailnet().await;
    bekle("açılış", || m.durum() == Durum::Acik).await;
    t.gitti().await;
    let t = Tunel::kur(&m, M4);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!atiyor(&d).await, "yollar kurulmadan çözüldü");
    t.paket(M4, [10, 64, 0, 1]).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(atiyor(&d).await);
    m.kapat();
}

#[tokio::test]
async fn adres_degisince_yeni_adresle_baslar() {
    let d = Dizin::yeni(true);
    let m = d.hep_acik();
    let t = Tunel::bagli(&m, M4).await;
    bekle("açılış", || m.durum() == Durum::Acik).await;
    t.gitti().await;
    let _t = Tunel::bagli(&m, [10, 64, 0, 9]).await;
    bekle("yeni adres", || d.basladi() == ["10.64.0.7", "10.64.0.9"]).await;
    m.kapat();
}

#[tokio::test]
async fn acilirken_tunel_giderse_giris_hatayla_doner() {
    let d = Dizin::yeni(false);
    d.isaret("yavas");
    let m = d.motor();
    let t = Tunel::bagli(&m, M4).await;
    let mm = m.clone();
    let giris = tokio::spawn(async move { mm.giris("tskey-auth-x".into()).await });
    bekle("süreç", || nabiz(&d.0) > 0).await;
    t.gitti().await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!atiyor(&d).await);
    let c = tokio::time::timeout(Duration::from_secs(3), giris).await.expect("giriş takıldı").unwrap();
    assert!(c.unwrap_err().contains("Mullvad"));
    assert!(!m.oturum());
    m.kapat();
}

/// Sunucu (`hep_acik`): servis açılışında tünel yokken başlamaz; tünelle başlar, uzun kesintide durur, dönünce
/// paket beklemeden kendiliğinden açılır.
#[tokio::test]
async fn hep_acik_tuneli_izler() {
    let d = Dizin::yeni(true);
    let m = d.hep_acik();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(d.basladi().is_empty(), "tünel yokken başladı");
    let t = Tunel::bagli(&m, M4).await;
    bekle("açılış", || m.durum() == Durum::Acik).await;
    t.gitti().await;
    bekle("uyku", || m.durum() == Durum::Uyku).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(d.basladi().len(), 1, "tünel yokken yeniden başladı");
    let _t = Tunel::bagli(&m, M4).await;
    bekle("kendiliğinden açılış", || m.durum() == Durum::Acik).await;
    m.kapat();
}

// --- 2. Mullvad bağlı değilken oturum açma ---

#[tokio::test]
async fn tunelsiz_giris_reddedilir() {
    let d = Dizin::yeni(false);
    let m = d.motor();
    let c = tokio::time::timeout(Duration::from_secs(3), m.giris("tskey-auth-x".into())).await.expect("giriş takıldı");
    assert_eq!(c, Err("Önce Mullvad'a bağlan".to_string()));
    assert!(d.basladi().is_empty(), "motor tünelsiz başladı: {:?}", d.basladi());

    // Bağlıyken açılır; kesilince yine reddedilir.
    let t = Tunel::bagli(&m, M4).await;
    m.giris("tskey-auth-x".into()).await.unwrap();
    assert_eq!(d.basladi(), ["10.64.0.7"]);
    m.cikis().await.unwrap();
    t.gitti().await;
    assert!(m.giris("tskey-auth-x".into()).await.is_err());
    assert_eq!(d.basladi().len(), 1);
    m.kapat();
}

// --- 3. Oturumu kapat ---

#[tokio::test]
async fn hata_beklerken_cikis_anahtari_siler() {
    let d = Dizin::yeni(true);
    d.isaret("bozuk");
    let m = d.motor();
    let t = Tunel::bagli(&m, M4).await;
    t.tailnet().await;
    bekle("hata", || !m.bilgi().son_hata.is_empty()).await;
    m.cikis().await.unwrap();
    assert!(!d.anahtar_var(), "\"anahtar silindi\" dendi ama duruyor");
    assert!(!m.oturum());
    m.kapat();
}

/// Mullvad kesikken de oturum kapatılabilir (donmuş süreç çözülmeden ölür).
#[tokio::test]
async fn tunelsiz_cikis_anahtari_siler() {
    let d = Dizin::yeni(true);
    let m = d.motor();
    let t = Tunel::bagli(&m, M4).await;
    t.tailnet().await;
    bekle("açılış", || m.durum() == Durum::Acik).await;
    t.gitti().await;
    m.cikis().await.unwrap();
    assert!(!d.anahtar_var() && !m.oturum());
    assert!(!atiyor(&d).await);
    m.kapat();
}

/// Hata sonrası beklerken gelen "motoru kapat" yutulmamalı: eski motor yenisiyle aynı anahtarı kullanmasın.
#[tokio::test]
async fn hata_beklerken_kapat_yoneticiyi_bitirir() {
    let d = Dizin::yeni(true);
    d.isaret("bozuk");
    let m = d.hep_acik();
    let _t = Tunel::bagli(&m, M4).await;
    bekle("hata", || !m.bilgi().son_hata.is_empty()).await;
    m.kapat();
    let n = d.basladi().len();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(d.basladi().len(), n, "kapatılan motor yeniden başladı");
}
