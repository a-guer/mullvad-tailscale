//! Mullvad tüneli ile ts-motor süreci arasındaki bağ: süreç yalnız tünel açıkken çalışır.
//!
//! ts-motor'un soketleri sıradan soketlerdir; Mullvad tüneli yokken paketleri gerçek IP'den çıkar. Bu yüzden tünel
//! gidince süreç aynı anda (eşzamanlı, yöneticiyi beklemeden) SIGSTOP ile dondurulur: donmuş süreç paket
//! yollayamaz. Mullvad her yeniden bağlanmada ve sunucu değişiminde cihazı yeniden kurar; tünel kısa sürede aynı
//! adresle dönerse süreç SIGCONT ile kaldığı yerden sürer (yeniden açılış 5–10 sn). Dönmezse yönetici öldürür.
use gotatun::packet::{Ip, Packet};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use std::future::{Future, poll_fn};
use std::io;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

/// Tünelin adresleri ve uygulamalara yazan kanal.
#[derive(Clone)]
pub struct Baglanti {
    pub mullvad4: Option<[u8; 4]>,
    pub mullvad6: Option<[u8; 16]>,
    pub uygulama: mpsc::Sender<Packet<Ip>>,
}

impl Baglanti {
    /// Sürecin `-arayuz-ip`'si.
    fn ip(&self) -> Option<IpAddr> {
        self.mullvad4.map(IpAddr::from).or(self.mullvad6.map(IpAddr::from))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hal {
    /// Tünel açık (adresi, açıldığı an).
    Acik(IpAddr, Instant),
    /// Tünel yok (gittiği an).
    Yok(Instant),
}

/// Sürecin tüneli neden kayboldu.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kayip {
    /// Bekleme süresi doldu.
    Sure,
    /// Tünel başka adresle döndü (Mullvad anahtarı yenilendi).
    Adres,
}

struct Surec {
    no: u64,
    pid: Pid,
    ip: IpAddr,
}

struct Ic {
    /// Son verilen sargı/süreç numarası.
    sayac: u64,
    /// Bu numaraya kadarki sargılar bırakıldı; artık tünel açamazlar.
    giden: u64,
    /// Tüneli açan sargı.
    acan: u64,
    hal: Hal,
    baglanti: Option<Baglanti>,
    mtu: u16,
    surecler: Vec<Surec>,
}

impl Ic {
    fn isaret(&self, ip: Option<IpAddr>, s: Signal) {
        for p in self.surecler.iter().filter(|p| ip.is_none_or(|ip| p.ip == ip)) {
            if let Err(e) = kill(p.pid, s) {
                log::error!("Tailscale: ts-motor'a {s} gönderilemedi: {e}");
            }
        }
    }

    fn kapat(&mut self) {
        if matches!(self.hal, Hal::Acik(..)) {
            self.isaret(None, Signal::SIGSTOP);
            self.hal = Hal::Yok(Instant::now());
            self.baglanti = None;
        }
    }
}

pub struct Tunel {
    ic: Mutex<Ic>,
    degisti: watch::Sender<()>,
}

impl Default for Tunel {
    fn default() -> Self {
        let ic = Ic { sayac: 0, giden: 0, acan: 0, hal: Hal::Yok(Instant::now()), baglanti: None, mtu: 0, surecler: Vec::new() };
        Tunel { ic: Mutex::new(ic), degisti: watch::Sender::new(()) }
    }
}

impl Tunel {
    fn kilit(&self) -> MutexGuard<'_, Ic> {
        self.ic.lock().expect("kilit")
    }

    /// Yeni sargının numarası. Tüneli henüz açmaz (bkz. [`Tunel::ac`]).
    pub fn yeni_sargi(&self) -> u64 {
        let mut ic = self.kilit();
        ic.sayac += 1;
        ic.sayac
    }

    /// Tünel paket taşıyor: donmuş süreç aynı adresliyse sürer. Bırakılmış bir sargı tünel açamaz (false).
    pub fn ac(&self, no: u64, b: Baglanti) -> bool {
        {
            let mut ic = self.kilit();
            let Some(ip) = b.ip() else { return false };
            if no <= ic.giden || no < ic.acan {
                return false;
            }
            ic.kapat(); // eski tünel bırakılmadan yenisi geldiyse adres değişmiş olabilir
            ic.acan = no;
            ic.hal = Hal::Acik(ip, Instant::now());
            ic.baglanti = Some(b);
            ic.isaret(Some(ip), Signal::SIGCONT);
        }
        self.degisti.send_replace(());
        true
    }

    /// Sargı okuyamıyor (TUN gitti); yeniden okursa `ac` ile döner.
    pub fn dur(&self, no: u64) {
        {
            let mut ic = self.kilit();
            if ic.acan != no {
                return;
            }
            ic.kapat();
        }
        self.degisti.send_replace(());
    }

    /// Sargı bırakıldı. Daha yeni bir sargı tüneli açtıysa ona dokunmaz.
    pub fn gitti(&self, no: u64) {
        {
            let mut ic = self.kilit();
            ic.giden = ic.giden.max(no);
            if ic.acan > no {
                return;
            }
            ic.kapat();
        }
        self.degisti.send_replace(());
    }

    /// Mullvad tüneli indirmek üzere: şimdiye kadarki bütün sargılar bırakılmış sayılır.
    pub fn kapaniyor(&self) {
        let no = self.kilit().sayac;
        self.gitti(no);
    }

    pub fn hal(&self) -> Hal {
        self.kilit().hal
    }

    pub fn var(&self) -> bool {
        matches!(self.hal(), Hal::Acik(..))
    }

    pub fn baglanti(&self) -> Option<Baglanti> {
        self.kilit().baglanti.clone()
    }

    pub fn mtu(&self) -> u16 {
        self.kilit().mtu
    }

    pub fn mtu_yaz(&self, mtu: u16) {
        self.kilit().mtu = mtu;
    }

    pub fn izle(&self) -> watch::Receiver<()> {
        self.degisti.subscribe()
    }

    /// Süreci tünelin adresiyle başlatır; tünel yoksa başlatmaz (None). Başlatma ve kayıt tek kilit altında: tünel
    /// arada giderse süreç kayıtlıdır ve dondurulur.
    pub fn baslat(&self, cmd: &mut Command) -> io::Result<Option<(u64, IpAddr, Child)>> {
        let mut ic = self.kilit();
        let Hal::Acik(ip, _) = ic.hal else { return Ok(None) };
        let cocuk = cmd.arg("-arayuz-ip").arg(ip.to_string()).spawn()?;
        ic.sayac += 1;
        let no = ic.sayac;
        if let Some(pid) = cocuk.id().and_then(|p| i32::try_from(p).ok()) {
            ic.surecler.push(Surec { no, pid: Pid::from_raw(pid), ip });
        }
        Ok(Some((no, ip, cocuk)))
    }

    /// Sürecin bitmesini bekler. Pid, kaydı silinmeden serbest kalmasın (başka bir sürece sinyal gitmesin) diye
    /// toplama kilit altında.
    pub async fn topla(&self, no: u64, cocuk: &mut Child) {
        let mut bitti = std::pin::pin!(cocuk.wait());
        poll_fn(|cx| {
            let mut ic = self.kilit();
            let r = bitti.as_mut().poll(cx).map(|_| ());
            if r.is_ready() {
                ic.surecler.retain(|s| s.no != no);
            }
            r
        })
        .await;
    }

    pub fn sil(&self, no: u64) {
        self.kilit().surecler.retain(|s| s.no != no);
    }

    /// `ip` ile başlamış süreç için tünel geri gelmeyecekse biter: `bekleme` doldu ya da adres değişti.
    pub async fn kayip(&self, ip: IpAddr, bekleme: Duration) -> Kayip {
        let mut rx = self.izle();
        loop {
            rx.borrow_and_update();
            let son = match self.hal() {
                Hal::Acik(a, _) if a != ip => return Kayip::Adres,
                Hal::Acik(..) => None,
                Hal::Yok(t) => Some(t + bekleme),
            };
            let degisti = async {
                let _ = rx.changed().await;
            };
            match son {
                None => degisti.await,
                Some(son) => tokio::select! {
                    () = degisti => {}
                    () = tokio::time::sleep_until(son) => return Kayip::Sure,
                },
            }
        }
    }
}
