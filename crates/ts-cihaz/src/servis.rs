//! Platform katmanı (Mullvad servisi çağırır; masaüstü ve Android aynı): açılışta motor, oturum aç /
//! durum / çıkış (yönetim arayüzü → CLI, Android ekranı). Ayarlar `<ayar dizini>/tailscale/ayar.json`.
use crate::motor::{Durum, Motor, MotorAyar, TUNEL_YOK};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub const DIZIN: &str = "tailscale";
const AYAR_DOSYASI: &str = "ayar.json";
const VARSAYILAN_BOSTA_SN: u64 = 60;
/// Yeniden bağlanma, sunucu değişimi ve kısa Wi-Fi ↔ hücresel geçişleri sığar; gerçekten kapatılınca süreç kalmaz.
const TUNEL_BEKLEME: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct ServisAyar {
    pub ayar_dizini: PathBuf,
    /// ts-motor ikilisi (Android: nativeLibraryDir/libtsmotor.so; masaüstü: servisin yanında).
    pub motor_yolu: PathBuf,
    /// Varsayılan cihaz adı (ayar.json'daki "ad" önce gelir).
    pub cihaz_adi: String,
    /// Telefon: dışarıdan yeni TCP bağlantısı düşer.
    pub telefon: bool,
}

/// Kullanıcı ayarları (kalıcı).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct KullaniciAyari {
    /// Kontrol sunucusu; boş: Tailscale.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kontrol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ad: String,
    /// (son ek, eş adı): ör. ("ic.ornek.example", "sunucu").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub takmalar: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bosta_sn: Option<u64>,
    /// Sunucu: Tailscale hep açık (eşler her an ulaşabilsin).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hep_acik: bool,
}

impl ServisAyar {
    fn dizin(&self) -> PathBuf {
        self.ayar_dizini.join(DIZIN)
    }

    pub fn kullanici(&self) -> KullaniciAyari {
        std::fs::read(self.dizin().join(AYAR_DOSYASI)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn kullanici_yaz(&self, k: &KullaniciAyari) -> Result<(), String> {
        std::fs::create_dir_all(self.dizin()).map_err(|e| e.to_string())?;
        izinler(&self.dizin());
        let v = serde_json::to_vec_pretty(k).map_err(|e| e.to_string())?;
        std::fs::write(self.dizin().join(AYAR_DOSYASI), v).map_err(|e| e.to_string())
    }

    fn motor_ayari(&self) -> MotorAyar {
        let k = self.kullanici();
        MotorAyar {
            motor_yolu: self.motor_yolu.clone(),
            dizin: self.dizin(),
            ad: if k.ad.is_empty() { self.cihaz_adi.clone() } else { k.ad },
            kontrol: k.kontrol,
            bosta: Duration::from_secs(k.bosta_sn.unwrap_or(VARSAYILAN_BOSTA_SN).max(5)),
            hep_acik: k.hep_acik,
            tunel_bekleme: TUNEL_BEKLEME,
            gelen_kapali: self.telefon,
            takmalar: k.takmalar,
            ortam: Vec::new(),
        }
    }
}

#[cfg(unix)]
fn izinler(d: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
}
#[cfg(not(unix))]
fn izinler(_: &std::path::Path) {}

/// ts-motor ikilisinin yeri. Android: uygulamanın native kütüphane dizini (APK'da `lib/<abi>/libtsmotor.so`,
/// `useLegacyPackaging` ile dosya olarak açılır; çalıştırılabilen tek uygulama dizini). Dizin, bu sürecin
/// yüklediği `libmullvad_jni.so`'dan bulunur. Masaüstü: servis ikilisinin yanında `mullvad-ts-motor` (Mac:
/// `Mullvad VPN.app/Contents/Resources/`, Linux: `/usr/bin/`; Mullvad'ın build.sh'ı koyar).
pub fn motor_yolu() -> PathBuf {
    if cfg!(target_os = "android")
        && let Some(d) = yuklu_kutuphane_dizini("libmullvad_jni.so")
    {
        return d.join("libtsmotor.so");
    }
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|p| p.join(if cfg!(windows) { "mullvad-ts-motor.exe" } else { "mullvad-ts-motor" })))
        .unwrap_or_else(|| PathBuf::from("mullvad-ts-motor"))
}

fn yuklu_kutuphane_dizini(ad: &str) -> Option<PathBuf> {
    let haritalar = std::fs::read_to_string("/proc/self/maps").ok()?;
    haritalar.lines().find_map(|s| {
        let yol = s.split_whitespace().nth(5)?;
        (yol.ends_with(ad) && yol.starts_with('/')).then(|| std::path::Path::new(yol).parent().map(PathBuf::from))?
    })
}

/// Tailnet'teki varsayılan cihaz adı (Tailscale yönetim panelinden değiştirilebilir).
pub fn varsayilan_ad() -> String {
    if cfg!(target_os = "android") {
        return "android".into();
    }
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| if cfg!(target_os = "macos") { "mac".into() } else { "masaustu".into() })
}

static AYAR: std::sync::OnceLock<ServisAyar> = std::sync::OnceLock::new();

/// Servis açılışında bir kez.
pub fn ayarla(a: ServisAyar) {
    let _ = AYAR.set(a);
}

pub fn gecerli() -> Result<&'static ServisAyar, String> {
    AYAR.get().ok_or_else(|| "tailscale ayarlanmadı".to_string())
}

/// Açılışta: ts-motor ikilisi varsa motoru kurar (Uyku; süreç ilk tailnet paketinde açılır). Oturum yoksa
/// motor yine kurulur ama paketler süreç açmadan düşer.
pub fn acilis(a: &ServisAyar) -> Option<Arc<Motor>> {
    if !a.motor_yolu.exists() {
        eprintln!("ts-cihaz: {} yok; Tailscale devre dışı", a.motor_yolu.display());
        return None;
    }
    Some(crate::baslat(a.motor_ayari()))
}

/// Oturum aç (yalnız Mullvad bağlıyken: motor tünelsiz başlamaz): `anahtar` Tailscale ön yetki anahtarı (`tskey-auth-…`); `kontrol` boş değilse kaydedilir.
/// Mullvad tüneli yeniden bağlanmadan çalışır (sargı motoru tünel kurulurken alır; motor yoksa kurulur ve
/// tünel bir kez yeniden bağlanmalı).
pub async fn giris(a: &ServisAyar, anahtar: &str, kontrol: Option<&str>) -> Result<String, String> {
    let anahtar = anahtar.trim();
    if anahtar.is_empty() {
        return Err("anahtar boş".into());
    }
    if crate::motor().is_some_and(|m| !m.tunel_var()) {
        return Err(TUNEL_YOK.into());
    }
    if let Some(k) = kontrol {
        let mut ka = a.kullanici();
        ka.kontrol = k.trim().to_string();
        a.kullanici_yaz(&ka)?;
    }
    let (m, yeni) = match crate::motor() {
        Some(m) if m.ayar().kontrol == a.motor_ayari().kontrol => (m, false),
        _ => (acilis(a).ok_or("ts-motor bulunamadı")?, true),
    };
    let mut s = m.giris(anahtar.to_string()).await?;
    if yeni {
        s.push_str("; Mullvad bağlantısını bir kez yenile");
    }
    Ok(s)
}

pub fn durum(a: &ServisAyar) -> String {
    let Some(m) = crate::motor() else {
        return if a.motor_yolu.exists() { "kapalı".into() } else { "ts-motor yok".into() };
    };
    let b = m.bilgi();
    if !m.oturum() {
        return if b.giris_url.is_empty() { "oturum yok".into() } else { format!("oturum yok (giriş gerekli: {})", b.giris_url) };
    }
    let tunel = m.tunel_var();
    let d = match m.durum() {
        _ if !tunel => "uyku",
        Durum::Uyku => "uyku",
        Durum::Aciliyor => "açılıyor",
        Durum::Acik => "açık",
        Durum::Kapaniyor => "kapanıyor",
    };
    let ip = b.ip4.map(|a| a.to_string()).unwrap_or_else(|| "?".into());
    let mut s = format!("{ip} {} — {d}, {} eş", b.dns, b.esler.len());
    if !tunel {
        s.push_str(", Mullvad bağlı değil");
    }
    if let Some(t) = b.son_acilis {
        s.push_str(&format!(", son açılış {} ms", t.as_millis()));
    }
    if !b.son_hata.is_empty() {
        s.push_str(&format!(", son hata: {}", b.son_hata));
    }
    s
}

pub async fn cikis(_a: &ServisAyar) -> Result<String, String> {
    let m = crate::motor().ok_or("motor yok")?;
    if !m.oturum() {
        return Err("oturum yok".into());
    }
    m.cikis().await?;
    Ok("oturum kapatıldı; cihaz anahtarı silindi (Tailscale yönetim panelinden de kaldır)".into())
}

/// Takma son ek ekle/kaldır (ör. `ic.ornek.example` → `sunucu`). Yeni motor ayarı bir sonraki açılışta.
pub fn takma(a: &ServisAyar, sonek: &str, es: Option<&str>) -> Result<String, String> {
    let mut k = a.kullanici();
    k.takmalar.retain(|(s, _)| s != sonek);
    if let Some(e) = es {
        k.takmalar.push((sonek.to_string(), e.to_string()));
    }
    a.kullanici_yaz(&k)?;
    if let Some(m) = crate::motor()
        && m.durum() == Durum::Uyku
    {
        acilis(a);
    }
    Ok("kaydedildi".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kullanici_ayari_gidis_donus() {
        let d = std::env::temp_dir().join(format!("ts-cihaz-servis-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = ServisAyar { ayar_dizini: d.clone(), motor_yolu: "/yok".into(), cihaz_adi: "telefon".into(), telefon: true };
        assert_eq!(a.kullanici(), KullaniciAyari::default());
        let k = KullaniciAyari { kontrol: "https://hs.example".into(), takmalar: vec![("ic.example".into(), "sunucu".into())], ..Default::default() };
        a.kullanici_yaz(&k).unwrap();
        assert_eq!(a.kullanici(), k);
        let m = a.motor_ayari();
        assert_eq!(m.ad, "telefon");
        assert_eq!(m.bosta, Duration::from_secs(60));
        assert!(m.gelen_kapali);
        assert_eq!(m.dizin, d.join(DIZIN));
        assert!(acilis(&a).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }
}
