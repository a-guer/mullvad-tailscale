//! ts-motor sürecinin yaşam döngüsü: Uyku → (ilk tailnet paketi) Açılıyor → (hazir) Açık → (boşta) Kapanıyor →
//! Uyku. Uykuda süreç, zamanlayıcı ve soket yok. Süreç yalnız Mullvad tüneli varken çalışır (bkz. `tunel.rs`). Sıcak yol (Açık): NAT + tek `send`; tahsis yok.
use crate::dns::{Adlar, Kayit};
use crate::nat::{self, Adresler};
use crate::olay::{self, Olay};
use crate::tunel::{Baglanti, Hal, Tunel};
use command_fds::{CommandFdExt, FdMapping};
use gotatun::packet::{Ip, Packet};
use std::collections::VecDeque;
use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::UnixDatagram;
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::{mpsc, oneshot};

/// Açılışta bekleyen paket kuyruğu sınırı (sayı, bayt). Aşılırsa en eskiler düşer.
const KUYRUK_SAYI: usize = 512;
const KUYRUK_BAYT: usize = 1 << 20;
/// "hazir" bu sürede gelmezse süreç öldürülür.
const ACILIS_SURESI: Duration = Duration::from_secs(30);
/// "kapat"tan sonra bu süre içinde çıkmazsa öldürülür.
const KAPANIS_SURESI: Duration = Duration::from_secs(3);
const GERI_EN_AZ: Duration = Duration::from_secs(1);
const GERI_EN_COK: Duration = Duration::from_secs(60);
const ADLAR_DOSYASI: &str = "adlar.json";
const DURUM_DOSYASI: &str = "tailscaled.state";
/// Mullvad bağlı değilken oturum açma isteğinin cevabı (kullanıcı görür).
pub const TUNEL_YOK: &str = "Önce Mullvad'a bağlan";

#[derive(Debug, Clone)]
pub struct MotorAyar {
    /// ts-motor ikilisi (Android: nativeLibraryDir/libtsmotor.so).
    pub motor_yolu: PathBuf,
    /// Durum dizini (cihaz anahtarı, port, ad tablosu), 0700.
    pub dizin: PathBuf,
    /// Tailnet'teki cihaz adı.
    pub ad: String,
    /// Kontrol sunucusu ("" = Tailscale).
    pub kontrol: String,
    /// Bu süre tailnet trafiği olmazsa süreç kapanır.
    pub bosta: Duration,
    /// Sunucu: süreç oturum varken hep açık (açılışta başlar, boşta kapanmaz, çökerse yeniden başlar);
    /// eşler her an ulaşabilir. `bosta` yok sayılır.
    pub hep_acik: bool,
    /// Mullvad tüneli gidince süreç dondurulur; bu süre içinde aynı adresle dönmezse öldürülür.
    pub tunel_bekleme: Duration,
    /// Dışarıdan yeni TCP bağlantısı düşer (telefon).
    pub gelen_kapali: bool,
    /// Takma son ekler: (son ek, eş adı), ör. ("ic.ornek.example", "sunucu").
    pub takmalar: Vec<(String, String)>,
    /// Sürece ek ortam değişkenleri (deneme).
    pub ortam: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Durum {
    Uyku = 0,
    Aciliyor = 1,
    Acik = 2,
    Kapaniyor = 3,
}

impl Durum {
    fn oku(v: u8) -> Durum {
        match v {
            1 => Durum::Aciliyor,
            2 => Durum::Acik,
            3 => Durum::Kapaniyor,
            _ => Durum::Uyku,
        }
    }
}

/// Sıcak yolun tek kilidi: adresler ve (Açık iken) motorun soketi.
#[derive(Default)]
struct Yol {
    adres: Adresler,
    soket: Option<Arc<UnixDatagram>>,
}

#[derive(Debug, Clone, Default)]
pub struct Bilgi {
    pub ip4: Option<std::net::Ipv4Addr>,
    pub ip6: Option<std::net::Ipv6Addr>,
    pub dns: String,
    pub esler: Vec<olay::Es>,
    pub son_hata: String,
    pub giris_url: String,
    pub acilis_sayisi: u64,
    pub son_acilis: Option<Duration>,
}

enum Komut {
    Paket(Vec<u8>),
    Giris { anahtar: String, cevap: oneshot::Sender<Result<String, String>> },
    Cikis(oneshot::Sender<Result<(), String>>),
    Kapat,
}

pub struct Motor {
    ayar: MotorAyar,
    tunel: Arc<Tunel>,
    durum: AtomicU8,
    oturum: AtomicBool,
    t0: Instant,
    son: AtomicU64,
    yol: RwLock<Yol>,
    adlar: RwLock<Arc<Adlar>>,
    uygulama: RwLock<Option<mpsc::Sender<Packet<Ip>>>>,
    /// Mullvad tünel MTU'su (0: henüz bildirilmedi); iç sınır `yol.adres.ic_sinir`'de.
    mullvad_mtu: AtomicU16,
    /// `yol.adres.ic_sinir`'in kilitsiz kopyası (her pakette okunur).
    ic_sinir: AtomicU16,
    bilgi: Mutex<Bilgi>,
    komut: mpsc::Sender<Komut>,
}

impl Motor {
    /// Motoru kurar ve yöneticisini çalışan tokio çalışma zamanında başlatır. Süreç başlatmaz (Uyku).
    pub fn yeni(ayar: MotorAyar) -> Arc<Motor> {
        Motor::devral(ayar, None)
    }

    /// `eski` motorun yerine geçer: Mullvad tünelinin hâlini paylaşır.
    pub(crate) fn devral(ayar: MotorAyar, eski: Option<&Motor>) -> Arc<Motor> {
        let tunel = eski.map(|e| e.tunel.clone()).unwrap_or_default();
        let (ktx, krx) = mpsc::channel(KUYRUK_SAYI);
        let oturum = ayar.dizin.join(DURUM_DOSYASI).exists();
        let m = Arc::new(Motor {
            durum: AtomicU8::new(Durum::Uyku as u8),
            oturum: AtomicBool::new(oturum),
            t0: Instant::now(),
            son: AtomicU64::new(0),
            yol: RwLock::new(Yol::default()),
            adlar: RwLock::new(Arc::new(Adlar::default())),
            uygulama: RwLock::new(None),
            mullvad_mtu: AtomicU16::new(0),
            ic_sinir: AtomicU16::new(Adresler::default().ic_sinir),
            bilgi: Mutex::new(Bilgi::default()),
            komut: ktx,
            tunel,
            ayar,
        });
        if let Some(b) = m.tunel.baglanti() {
            m.baglanti_yaz(&b);
        }
        if m.tunel.mtu() != 0 {
            m.mtu(m.tunel.mtu());
        }
        if let Some(o) = adlar_oku(&m.ayar.dizin) {
            m.hazir_isle(&o);
        }
        tokio::spawn(m.clone().yonet(krx));
        m
    }

    pub fn durum(&self) -> Durum {
        Durum::oku(self.durum.load(Ordering::Acquire))
    }

    pub fn bilgi(&self) -> Bilgi {
        self.bilgi.lock().expect("kilit").clone()
    }

    pub fn ayar(&self) -> &MotorAyar {
        &self.ayar
    }

    /// Oturum var mı (cihaz anahtarı diskte). Yoksa tailnet paketleri süreç açmadan düşer.
    pub fn oturum(&self) -> bool {
        self.oturum.load(Ordering::Acquire)
    }

    pub fn adlar(&self) -> Arc<Adlar> {
        self.adlar.read().expect("kilit").clone()
    }

    /// Bilinen bir eşin ya da bu cihazın tailnet IPv4 adresi mi?
    pub fn es_adresi(&self, a: [u8; 4]) -> bool {
        crate::ag::tailnet_v4(a) && (self.adlar().v4_var(a) || self.bilgi.lock().expect("kilit").ip4.is_some_and(|i| i.octets() == a))
    }

    /// Tünel açık: Mullvad TUN adresleri ve uygulamalara yazan kanal. Sargısız kullanım (deneme) için; sargı
    /// [`Motor::yeni_sargi`] ve [`Motor::tunel_ac`] kullanır.
    pub fn tunel(&self, mullvad4: Option<[u8; 4]>, mullvad6: Option<[u8; 16]>, uygulama: mpsc::Sender<Packet<Ip>>) {
        self.tunel_ac(self.yeni_sargi(), mullvad4, mullvad6, uygulama);
    }

    pub(crate) fn yeni_sargi(&self) -> u64 {
        self.tunel.yeni_sargi()
    }

    /// Sargının tüneli paket taşıyor (her tünelde bir kez).
    pub(crate) fn tunel_ac(&self, sargi: u64, mullvad4: Option<[u8; 4]>, mullvad6: Option<[u8; 16]>, uygulama: mpsc::Sender<Packet<Ip>>) {
        let b = Baglanti { mullvad4, mullvad6, uygulama };
        if self.tunel.ac(sargi, b.clone()) {
            self.baglanti_yaz(&b);
        }
    }

    /// Sargı TUN'dan okuyamıyor.
    pub(crate) fn tunel_dur(&self, sargi: u64) {
        self.tunel.dur(sargi);
    }

    /// Sargı bırakıldı: süreç dondurulur (bu çağrı dönmeden).
    pub(crate) fn tunel_gitti(&self, sargi: u64) {
        self.tunel.gitti(sargi);
    }

    /// Mullvad tüneli indirmek üzere (bkz. [`crate::tunel_kapaniyor`]).
    pub fn tunel_kapaniyor(&self) {
        self.tunel.kapaniyor();
    }

    /// Mullvad tüneli var mı? Yoksa süreç başlamaz, çalışan süreç donuktur.
    pub fn tunel_var(&self) -> bool {
        self.tunel.var()
    }

    fn baglanti_yaz(&self, b: &Baglanti) {
        {
            let mut y = self.yol.write().expect("kilit");
            y.adres.mullvad4 = b.mullvad4;
            y.adres.mullvad6 = b.mullvad6;
        }
        *self.uygulama.write().expect("kilit") = Some(b.uygulama.clone());
    }

    /// Mullvad tünel MTU'su (sargı açılışta ve her değişimde bildirir): iç sınır ve TCP MSS buradan.
    pub fn mtu(&self, mullvad_mtu: u16) {
        if self.mullvad_mtu.swap(mullvad_mtu, Ordering::Relaxed) == mullvad_mtu {
            return;
        }
        self.tunel.mtu_yaz(mullvad_mtu);
        let ic = nat::ic_sinir(mullvad_mtu);
        let a = {
            let mut y = self.yol.write().expect("kilit");
            y.adres.ic_sinir = ic;
            y.adres
        };
        self.ic_sinir.store(ic, Ordering::Relaxed);
        log::info!("Tailscale: Mullvad MTU {mullvad_mtu} → iç sınır {ic}, TCP MSS {}/{} (IPv4/IPv6)", a.mss4(), a.mss6());
    }

    #[inline]
    fn dokun(&self) {
        self.son.store(self.t0.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    /// Uygulamadan tailnet'e giden paket (hedefi tailnet'te; NAT'sız). Açıkken doğrudan sürece, değilse
    /// yöneticiye (uyandırır).
    #[inline]
    pub fn giden(&self, p: &mut [u8]) {
        if !self.oturum() {
            return;
        }
        if p.len() > usize::from(self.ic_sinir.load(Ordering::Relaxed)) && self.buyuk(p) {
            return;
        }
        self.gonder(p);
    }

    /// İç sınırı aşan paket (bkz. [`crate::boyut`]). true: işlendi (ICMP yazıldı ya da parçalar gitti).
    #[cold]
    fn buyuk(&self, p: &[u8]) -> bool {
        let mut cevap = [0u8; 576];
        match crate::boyut::karar(p, self.ic_sinir.load(Ordering::Relaxed), &mut cevap) {
            crate::boyut::Karar::Gec => false,
            crate::boyut::Karar::Icmp(n) => {
                let u = self.uygulama.read().expect("kilit").clone();
                if let (Some(u), Ok(ip)) = (u, Packet::copy_from(&cevap[..n]).try_into_ip()) {
                    let _ = u.try_send(ip);
                }
                true
            }
            crate::boyut::Karar::Parcalar(ps) => {
                for mut q in ps {
                    self.gonder(&mut q);
                }
                true
            }
        }
    }

    #[inline]
    fn gonder(&self, p: &mut [u8]) {
        self.dokun();
        if self.durum() == Durum::Acik {
            let y = self.yol.read().expect("kilit");
            if let Some(s) = &y.soket {
                if nat::giden(p, &y.adres) {
                    let _ = s.try_send(p); // dolu/kapalı: düşer (TCP yeniden gönderir)
                }
                return;
            }
        }
        let _ = self.komut.try_send(Komut::Paket(p.to_vec()));
    }

    /// Oturum aç (Tailscale ön yetki anahtarı). Süreç açılır, "hazir" beklenir, sonra boşta kapanır.
    pub async fn giris(&self, anahtar: String) -> Result<String, String> {
        if !self.tunel_var() {
            return Err(TUNEL_YOK.into());
        }
        let (tx, rx) = oneshot::channel();
        self.komut.send(Komut::Giris { anahtar, cevap: tx }).await.map_err(|_| "motor kapalı".to_string())?;
        rx.await.map_err(|_| "motor kapalı".to_string())?
    }

    /// Oturumu kapat: süreç durur, cihaz anahtarı ve ad tablosu silinir.
    pub async fn cikis(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.komut.send(Komut::Cikis(tx)).await.map_err(|_| "motor kapalı".to_string())?;
        rx.await.map_err(|_| "motor kapalı".to_string())?
    }

    /// Yöneticiyi ve süreci durdurur.
    pub fn kapat(&self) {
        let _ = self.komut.try_send(Komut::Kapat);
    }

    fn durum_yaz(&self, d: Durum) {
        self.durum.store(d as u8, Ordering::Release);
    }

    fn hazir_isle(&self, o: &Olay) {
        {
            let mut y = self.yol.write().expect("kilit");
            if o.ip4.is_some() || o.ip6.is_some() {
                y.adres.ts4 = o.ip4.map(|a| a.octets());
                y.adres.ts6 = o.ip6.map(|a| a.octets());
            }
        }
        let esler = o.esler.iter().map(|e| (e.dns.as_str(), Kayit { v4: e.ip4.map(|a| a.octets()), v6: e.ip6.map(|a| a.octets()) }));
        let sonek = (!o.sonek.is_empty()).then_some(o.sonek.as_str());
        *self.adlar.write().expect("kilit") = Arc::new(Adlar::kur(esler, sonek, &self.ayar.takmalar));
        let mut b = self.bilgi.lock().expect("kilit");
        if o.ip4.is_some() {
            b.ip4 = o.ip4;
            b.ip6 = o.ip6;
            b.dns = o.dns.clone();
        }
        b.esler = o.esler.clone();
    }

    fn hata(&self, ileti: impl Into<String>) {
        let ileti = ileti.into();
        eprintln!("ts-cihaz: {ileti}");
        self.bilgi.lock().expect("kilit").son_hata = ileti;
    }

    async fn yonet(self: Arc<Self>, mut rx: mpsc::Receiver<Komut>) {
        let mut kuyruk = Kuyruk::default();
        let mut geri = Duration::ZERO;
        let mut giris: Option<(String, oneshot::Sender<Result<String, String>>)> = None;
        let mut tunel = self.tunel.izle();
        loop {
            // --- Uyku ---
            self.durum_yaz(Durum::Uyku);
            tunel.borrow_and_update();
            let tunel_var = self.tunel_var();
            if !tunel_var {
                kuyruk.temizle();
                if let Some((_, c)) = giris.take() {
                    let _ = c.send(Err(TUNEL_YOK.into()));
                }
            }
            if !tunel_var || (kuyruk.bos() && giris.is_none() && !(self.ayar.hep_acik && self.oturum())) {
                tokio::select! {
                    k = rx.recv() => match k {
                        Some(Komut::Paket(p)) => kuyruk.ekle(p),
                        Some(Komut::Giris { anahtar, cevap }) => giris = Some((anahtar, cevap)),
                        Some(Komut::Cikis(c)) => { let _ = c.send(self.cikis_yap()); }
                        Some(Komut::Kapat) | None => return,
                    },
                    _ = tunel.changed() => {}
                }
                continue;
            }
            if giris.is_none() && !self.oturum() {
                kuyruk.temizle();
                continue;
            }

            // --- Açılıyor ---
            self.durum_yaz(Durum::Aciliyor);
            let t_acilis = Instant::now();
            let anahtar = giris.as_ref().map(|(a, _)| a.clone());
            let mut surec = match self.baslat(anahtar.as_deref()).await {
                Ok(Some(s)) => s,
                Ok(None) => continue, // tünel az önce gitti
                Err(e) => {
                    self.hata(format!("ts-motor başlatılamadı: {e}"));
                    if let Some((_, c)) = giris.take() {
                        let _ = c.send(Err(format!("ts-motor başlatılamadı: {e}")));
                    }
                    kuyruk.temizle();
                    let Some(g) = self.bekle_geri(&mut rx, geri).await else { return };
                    geri = g;
                    continue;
                }
            };
            let sonuc = self.acilis_bekle(&mut surec, &mut rx, &mut kuyruk, &mut giris).await;
            match sonuc {
                Acilis::Hazir(o) => {
                    if giris.is_some() {
                        self.oturum.store(true, Ordering::Release);
                    }
                    self.hazir_isle(&o);
                    adlar_yaz(&self.ayar.dizin, &o);
                    let mut b = self.bilgi.lock().expect("kilit");
                    b.acilis_sayisi += 1;
                    b.son_acilis = Some(t_acilis.elapsed());
                    b.giris_url.clear();
                }
                Acilis::GirisGerekli(url) => {
                    surec.oldur().await;
                    self.oturum.store(false, Ordering::Release);
                    self.bilgi.lock().expect("kilit").giris_url = url;
                    if let Some((_, c)) = giris.take() {
                        let _ = c.send(Err("anahtar kabul edilmedi (giriş gerekli)".into()));
                    }
                    kuyruk.temizle();
                    continue;
                }
                Acilis::Bitti(neden) => {
                    surec.oldur().await;
                    self.hata(format!("ts-motor açılamadı: {neden}"));
                    if let Some((_, c)) = giris.take() {
                        let _ = c.send(Err(neden));
                    }
                    kuyruk.temizle();
                    let Some(g) = self.bekle_geri(&mut rx, geri).await else { return };
                    geri = g;
                    continue;
                }
                // Tünel başka adresle döndüyse bekleyen giriş ve paketler yeni süreçle sürer; dönmediyse Uyku düşürür.
                Acilis::TunelGitti => {
                    surec.oldur().await;
                    continue;
                }
                Acilis::Cikis(c) => {
                    surec.oldur().await;
                    let _ = c.send(self.cikis_yap());
                    kuyruk.temizle();
                    continue;
                }
                Acilis::Kapat => {
                    surec.oldur().await;
                    return;
                }
            }

            // --- Açık ---
            geri = Duration::ZERO;
            {
                let y = self.yol.read().expect("kilit");
                for mut p in kuyruk.al() {
                    if nat::giden(&mut p, &y.adres) {
                        let _ = surec.soket.try_send(&p);
                    }
                }
            }
            self.yol.write().expect("kilit").soket = Some(surec.soket.clone());
            self.dokun();
            self.durum_yaz(Durum::Acik);
            if let Some((_, c)) = giris.take() {
                let b = self.bilgi();
                let _ = c.send(Ok(format!("oturum açık: {} ({})", b.ip4.map(|a| a.to_string()).unwrap_or_default(), b.dns)));
            }
            let okuyucu = tokio::spawn(self.clone().oku(surec.soket.clone())).abort_handle();
            let son = self.acik_kal(&mut surec, &mut rx, &mut giris).await;

            // --- Kapanıyor ---
            self.durum_yaz(Durum::Kapaniyor);
            self.yol.write().expect("kilit").soket = None;
            okuyucu.abort();
            match son {
                AcikSon::Bosta => surec.kapat().await,
                AcikSon::TunelGitti => surec.oldur().await,
                AcikSon::Bitti => {
                    surec.oldur().await;
                    let Some(g) = self.bekle_geri(&mut rx, geri).await else { return };
                    geri = g;
                }
                AcikSon::Cikis(c) => {
                    surec.kapat().await;
                    let _ = c.send(self.cikis_yap());
                }
                AcikSon::Kapat => {
                    surec.kapat().await;
                    return;
                }
            }
        }
    }

    async fn acilis_bekle(
        &self,
        s: &mut Surec,
        rx: &mut mpsc::Receiver<Komut>,
        kuyruk: &mut Kuyruk,
        giris: &mut Option<(String, oneshot::Sender<Result<String, String>>)>,
    ) -> Acilis {
        let basla = tokio::time::Instant::now();
        let zaman = tokio::time::sleep_until(basla + ACILIS_SURESI);
        let kayip = self.tunel.kayip(s.ip, self.ayar.tunel_bekleme);
        tokio::pin!(zaman, kayip);
        loop {
            tokio::select! {
                k = rx.recv() => match k {
                    Some(Komut::Paket(p)) => kuyruk.ekle(p),
                    Some(Komut::Giris { cevap, .. }) => {
                        let _ = cevap.send(Err(if giris.is_some() { "giriş sürüyor" } else { "motor açılıyor; sonra yeniden dene" }.into()));
                    }
                    Some(Komut::Cikis(c)) => return Acilis::Cikis(c),
                    Some(Komut::Kapat) | None => return Acilis::Kapat,
                },
                satir = s.olaylar.next_line() => match satir {
                    Ok(Some(satir)) => match serde_json::from_str::<Olay>(&satir) {
                        Ok(o) if o.olay == "hazir" => return Acilis::Hazir(o),
                        Ok(o) if o.olay == "giris_gerekli" => return Acilis::GirisGerekli(o.url),
                        Ok(o) if o.olay == "hata" => self.hata(format!("ts-motor: {}", o.ileti)),
                        Ok(_) => {}
                        Err(e) => self.hata(format!("ts-motor olayı bozuk: {e}")),
                    },
                    Ok(None) => return Acilis::Bitti("süreç beklenmedik biçimde bitti".into()),
                    Err(e) => return Acilis::Bitti(format!("olay okunamadı: {e}")),
                },
                _ = &mut kayip => return Acilis::TunelGitti,
                // Donuk geçen süre açılıştan sayılmaz.
                () = &mut zaman => {
                    let son = match self.tunel.hal() {
                        Hal::Acik(_, t) => t.max(basla) + ACILIS_SURESI,
                        Hal::Yok(_) => tokio::time::Instant::now() + ACILIS_SURESI,
                    };
                    if son <= tokio::time::Instant::now() {
                        return Acilis::Bitti(format!("{}s içinde hazır olmadı", ACILIS_SURESI.as_secs()));
                    }
                    zaman.as_mut().reset(son);
                }
            }
        }
    }

    async fn acik_kal(
        &self,
        s: &mut Surec,
        rx: &mut mpsc::Receiver<Komut>,
        giris: &mut Option<(String, oneshot::Sender<Result<String, String>>)>,
    ) -> AcikSon {
        let _ = giris;
        let kayip = self.tunel.kayip(s.ip, self.ayar.tunel_bekleme);
        tokio::pin!(kayip);
        loop {
            let son = Duration::from_millis(self.son.load(Ordering::Relaxed));
            let kalan = if self.ayar.hep_acik {
                Duration::from_secs(24 * 3600)
            } else {
                (son + self.ayar.bosta).saturating_sub(self.t0.elapsed())
            };
            if kalan.is_zero() {
                return AcikSon::Bosta;
            }
            tokio::select! {
                k = rx.recv() => match k {
                    // Açık'a geçerken yarışta kalan paket.
                    Some(Komut::Paket(mut p)) => {
                        let y = self.yol.read().expect("kilit");
                        if nat::giden(&mut p, &y.adres) {
                            let _ = s.soket.try_send(&p);
                        }
                    }
                    Some(Komut::Giris { cevap, .. }) => {
                        let _ = cevap.send(Err("oturum zaten açık; önce çıkış".into()));
                    }
                    Some(Komut::Cikis(c)) => return AcikSon::Cikis(c),
                    Some(Komut::Kapat) | None => return AcikSon::Kapat,
                },
                satir = s.olaylar.next_line() => match satir {
                    Ok(Some(satir)) => match serde_json::from_str::<Olay>(&satir) {
                        Ok(o) if o.olay == "esler" || o.olay == "hazir" => {
                            self.hazir_isle(&o);
                            adlar_yaz(&self.ayar.dizin, &o);
                        }
                        Ok(o) if o.olay == "hata" => self.hata(format!("ts-motor: {}", o.ileti)),
                        Ok(o) if o.olay == "giris_gerekli" => {
                            self.bilgi.lock().expect("kilit").giris_url = o.url;
                            self.oturum.store(false, Ordering::Release);
                            return AcikSon::Bitti;
                        }
                        Ok(_) => {}
                        Err(e) => self.hata(format!("ts-motor olayı bozuk: {e}")),
                    },
                    Ok(None) | Err(_) => {
                        self.hata("ts-motor beklenmedik biçimde bitti");
                        return AcikSon::Bitti;
                    }
                },
                _ = &mut kayip => return AcikSon::TunelGitti,
                _ = tokio::time::sleep(kalan) => {}
            }
        }
    }

    /// Süreçten gelen paketler: NAT → uygulamalara. Kuyrukta ne varsa bir uyanmada alınır.
    async fn oku(self: Arc<Self>, s: Arc<UnixDatagram>) {
        let mut buf = vec![0u8; 65536];
        loop {
            if s.readable().await.is_err() {
                return;
            }
            let uygulama = self.uygulama.read().expect("kilit").clone();
            let adres = self.yol.read().expect("kilit").adres;
            let mut alindi = false;
            loop {
                match s.try_recv(&mut buf) {
                    Ok(n) => {
                        alindi = true;
                        let p = &mut buf[..n];
                        if !nat::gelen(p, &adres, self.ayar.gelen_kapali) {
                            continue;
                        }
                        if let (Some(u), Ok(ip)) = (&uygulama, Packet::copy_from(p).try_into_ip()) {
                            let _ = u.try_send(ip);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return,
                }
            }
            if alindi {
                self.dokun();
            }
        }
    }

    /// Süreci başlatır; Mullvad tüneli yoksa başlatmaz (None).
    async fn baslat(&self, anahtar: Option<&str>) -> io::Result<Option<Surec>> {
        std::fs::create_dir_all(&self.ayar.dizin)?;
        let (ebeveyn, cocuk) = std::os::unix::net::UnixDatagram::pair()?;
        let sr = socket2::SockRef::from(&ebeveyn);
        let _ = sr.set_send_buffer_size(4 << 20);
        let _ = sr.set_recv_buffer_size(4 << 20);
        ebeveyn.set_nonblocking(true)?;
        let ebeveyn = UnixDatagram::from_std(ebeveyn)?;

        let mut cmd = tokio::process::Command::new(&self.ayar.motor_yolu);
        cmd.arg("-dizin").arg(&self.ayar.dizin).arg("-tun-fd").arg("3");
        if !self.ayar.ad.is_empty() {
            cmd.arg("-ad").arg(&self.ayar.ad);
        }
        if !self.ayar.kontrol.is_empty() {
            cmd.arg("-kontrol").arg(&self.ayar.kontrol);
        }
        cmd.envs(self.ayar.ortam.iter().map(|(a, b)| (a, b)));
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).kill_on_drop(true);
        cmd.fd_mappings(vec![FdMapping { parent_fd: OwnedFd::from(cocuk), child_fd: 3 }])
            .map_err(|e| io::Error::other(e.to_string()))?;
        let Some((no, ip, mut cocuk)) = self.tunel.baslat(&mut cmd)? else { return Ok(None) };
        drop(cmd); // çocuğun soket ucu ebeveynde kapansın
        let stdin = cocuk.stdin.take().ok_or_else(|| io::Error::other("stdin yok"))?;
        let stdout = cocuk.stdout.take().ok_or_else(|| io::Error::other("stdout yok"))?;
        let mut s = Surec { tunel: self.tunel.clone(), no, ip, cocuk, stdin, olaylar: BufReader::new(stdout).lines(), soket: Arc::new(ebeveyn) };
        let mut yap = serde_json::to_vec(&olay::Yapilandirma { anahtar }).map_err(io::Error::other)?;
        yap.push(b'\n');
        s.stdin.write_all(&yap).await?;
        Ok(Some(s))
    }

    /// Süreç durmuşken. Anahtar silinemezse oturum durur ve hata döner ("silindi" denmesin).
    fn cikis_yap(&self) -> Result<(), String> {
        for f in [DURUM_DOSYASI, ADLAR_DOSYASI, "port"] {
            match std::fs::remove_file(self.ayar.dizin.join(f)) {
                Err(e) if f == DURUM_DOSYASI && e.kind() != io::ErrorKind::NotFound => {
                    return Err(format!("cihaz anahtarı silinemedi: {e}"));
                }
                _ => {}
            }
        }
        self.oturum.store(false, Ordering::Release);
        {
            let mut y = self.yol.write().expect("kilit");
            y.adres.ts4 = None;
            y.adres.ts6 = None;
        }
        *self.adlar.write().expect("kilit") = Arc::new(Adlar::default());
        *self.bilgi.lock().expect("kilit") = Bilgi::default();
        Ok(())
    }

    /// Başarısız açılıştan sonra üstel geri çekilme; bu sürede gelen paketler düşer. None: motor kapatıldı.
    async fn bekle_geri(&self, rx: &mut mpsc::Receiver<Komut>, geri: Duration) -> Option<Duration> {
        let geri = (geri * 2).clamp(GERI_EN_AZ, GERI_EN_COK);
        let son = tokio::time::Instant::now() + geri;
        loop {
            tokio::select! {
                k = rx.recv() => match k {
                    Some(Komut::Paket(_)) => {}
                    Some(Komut::Giris { cevap, .. }) => { let _ = cevap.send(Err("motor yeniden denemeyi bekliyor".into())); }
                    Some(Komut::Cikis(c)) => {
                        let _ = c.send(self.cikis_yap());
                        return Some(Duration::ZERO);
                    }
                    Some(Komut::Kapat) | None => return None,
                },
                _ = tokio::time::sleep_until(son) => return Some(geri),
            }
        }
    }
}

enum Acilis {
    Hazir(Olay),
    GirisGerekli(String),
    Bitti(String),
    TunelGitti,
    Cikis(oneshot::Sender<Result<(), String>>),
    Kapat,
}

enum AcikSon {
    Bosta,
    Bitti,
    TunelGitti,
    Cikis(oneshot::Sender<Result<(), String>>),
    Kapat,
}

struct Surec {
    tunel: Arc<Tunel>,
    no: u64,
    /// Başladığı tünel adresi.
    ip: std::net::IpAddr,
    cocuk: Child,
    stdin: ChildStdin,
    olaylar: Lines<BufReader<ChildStdout>>,
    soket: Arc<UnixDatagram>,
}

impl Surec {
    /// Düzgün kapanış: "kapat", kısa bekleme, sonra öldür. Tünel yoksa süreç donuktur, düzgün kapanamaz: öldür.
    async fn kapat(mut self) {
        if self.tunel.var() {
            let _ = self.stdin.write_all(olay::KAPAT).await;
            if tokio::time::timeout(KAPANIS_SURESI, self.tunel.topla(self.no, &mut self.cocuk)).await.is_ok() {
                return;
            }
        }
        self.oldur().await;
    }

    async fn oldur(&mut self) {
        let _ = self.cocuk.start_kill();
        self.tunel.topla(self.no, &mut self.cocuk).await;
    }
}

impl Drop for Surec {
    /// Toplanmadan bırakılırsa (`kill_on_drop`) pid serbest kalmadan kaydı silinsin.
    fn drop(&mut self) {
        self.tunel.sil(self.no);
    }
}

#[derive(Default)]
struct Kuyruk {
    paketler: VecDeque<Vec<u8>>,
    bayt: usize,
}

impl Kuyruk {
    fn ekle(&mut self, p: Vec<u8>) {
        self.bayt += p.len();
        self.paketler.push_back(p);
        while self.paketler.len() > KUYRUK_SAYI || self.bayt > KUYRUK_BAYT {
            if let Some(e) = self.paketler.pop_front() {
                self.bayt -= e.len();
            }
        }
    }
    fn bos(&self) -> bool {
        self.paketler.is_empty()
    }
    fn temizle(&mut self) {
        self.paketler.clear();
        self.bayt = 0;
    }
    fn al(&mut self) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.bayt = 0;
        self.paketler.drain(..)
    }
}

/// Diskteki son eş listesi (DNS ve adresler uykudayken de bilinsin).
#[derive(serde::Serialize, serde::Deserialize)]
struct AdlarDosyasi {
    ip4: Option<std::net::Ipv4Addr>,
    ip6: Option<std::net::Ipv6Addr>,
    dns: String,
    sonek: String,
    esler: Vec<olay::Es>,
}

fn adlar_yaz(dizin: &std::path::Path, o: &Olay) {
    let d = AdlarDosyasi { ip4: o.ip4, ip6: o.ip6, dns: o.dns.clone(), sonek: o.sonek.clone(), esler: o.esler.clone() };
    let yol = dizin.join(ADLAR_DOSYASI);
    let gecici = dizin.join(format!("{ADLAR_DOSYASI}.yeni"));
    if let Ok(v) = serde_json::to_vec(&d)
        && std::fs::write(&gecici, v).is_ok()
    {
        let _ = std::fs::rename(&gecici, &yol);
    }
}

fn adlar_oku(dizin: &std::path::Path) -> Option<Olay> {
    let d: AdlarDosyasi = serde_json::from_slice(&std::fs::read(dizin.join(ADLAR_DOSYASI)).ok()?).ok()?;
    Some(Olay { olay: "hazir".into(), ip4: d.ip4, ip6: d.ip6, dns: d.dns, sonek: d.sonek, esler: d.esler, ..Default::default() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kuyruk_sinirli() {
        let mut k = Kuyruk::default();
        for i in 0..(KUYRUK_SAYI + 10) {
            k.ekle(vec![i as u8; 100]);
        }
        assert_eq!(k.paketler.len(), KUYRUK_SAYI);
        assert_eq!(k.paketler.front().unwrap()[0], 10);
        let mut k = Kuyruk::default();
        for _ in 0..20 {
            k.ekle(vec![0; 100_000]);
        }
        assert!(k.bayt <= KUYRUK_BAYT);
        assert_eq!(k.al().count(), KUYRUK_BAYT / 100_000);
        assert!(k.bos());
    }
}
