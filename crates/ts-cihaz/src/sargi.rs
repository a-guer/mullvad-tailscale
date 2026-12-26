//! TUN sargısı (Mullvad kancası). Uygulamalardan çıkan (`SarRx`): tailnet paketi → motor, bizim adımıza
//! DNS sorgusu → yerel cevap, gerisi aynen Mullvad'a. Mullvad'dan gelen (`SarTx`): aynen uygulamalara;
//! motorun gönderdikleri (tailnet'ten gelenler, DNS cevapları) ayrı bir görevle aynı TUN'a yazılır.
//! Motor yoksa saydam. Sargı motora Mullvad tünelinin hâlini de bildirir: TUN'dan ilk paket okununca açık, uçlardan
//! biri bırakılınca ya da okunamayınca kapalı.
use crate::ag::{Sinif, sinifla};
use crate::motor::Motor;
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::sync::mpsc;
use zerocopy::IntoBytes;

/// Uygulamalara yazan kanalın derinliği (tailnet'ten gelen patlamalar için).
const UYGULAMA_KUYRUGU: usize = 1024;

/// Sargının motordaki kaydı; bırakılınca tünel gitmiş sayılır.
struct Kayit {
    motor: Arc<Motor>,
    no: u64,
}

impl Drop for Kayit {
    fn drop(&mut self) {
        self.motor.tunel_gitti(self.no);
    }
}

pub struct SarTx<S> {
    ic: S,
    _kayit: Option<Kayit>,
    /// Uygulamaya yazan görev (TUN'un bir kopyasını tutar) ve MTU izleyicisi: sargı bırakılınca
    /// durdurulur ki eski TUN kapansın.
    gorevler: Vec<tokio::task::AbortHandle>,
}

pub struct SarRx<R> {
    ic: R,
    motor: Option<Bagli>,
    cikti: Vec<Packet<Ip>>,
    cevap: Box<[u8; 1500]>,
}

struct Bagli {
    kayit: Kayit,
    uygulama: mpsc::Sender<Packet<Ip>>,
    mullvad4: Option<[u8; 4]>,
    mullvad6: Option<[u8; 16]>,
    /// Tünel motora açık bildirildi.
    acik: bool,
}

impl Bagli {
    #[cold]
    fn ac(&mut self) {
        self.kayit.motor.tunel_ac(self.kayit.no, self.mullvad4, self.mullvad6, self.uygulama.clone());
        self.acik = true;
    }

    #[cold]
    fn dur(&mut self) {
        self.kayit.motor.tunel_dur(self.kayit.no);
        self.acik = false;
    }
}

/// Paket yolların TUN'a kurulduğunu gösteriyor mu? Android yolları cihazdan sonra kurar; o arada ts-motor
/// çalışsa paketleri tünelin dışından çıkardı. Çekirdeğin arayüz açılırken yolladığı çok noktaya yayınlar kanıt değil.
fn yol_kaniti(p: &[u8]) -> bool {
    match p.first().map(|b| b >> 4) {
        Some(4) => p.get(16).is_some_and(|a| *a < 224),
        Some(6) => p.get(24).is_some_and(|a| *a < 0xfe),
        _ => false,
    }
}

/// `uygulama_tx`: uygulamaların TUN'una doğrudan yazan uç (motorun paketleri). `tx`'ten ayrı: Mullvad'ın kendi
/// gönderim ucu (ör. Android'deki özel VPN yönlendiricisi) kopyalanabilir olmayabilir.
pub fn sar_ile<S: IpSend, W: IpSend, R: IpRecv>(
    motor: Option<Arc<Motor>>,
    tx: S,
    rx: R,
    mut uygulama_tx: W,
    mullvad4: Option<Ipv4Addr>,
    mullvad6: Option<Ipv6Addr>,
) -> (SarTx<S>, SarRx<R>) {
    let Some(m) = motor else {
        return (
            SarTx { ic: tx, _kayit: None, gorevler: Vec::new() },
            SarRx { ic: rx, motor: None, cikti: Vec::new(), cevap: Box::new([0; 1500]) },
        );
    };
    let (utx, mut urx) = mpsc::channel::<Packet<Ip>>(UYGULAMA_KUYRUGU);
    let yazici = tokio::spawn(async move {
        while let Some(p) = urx.recv().await {
            // Geçici hata (ör. ENOBUFS) tailnet'i tünel yenilenene kadar susturmasın; TUN gidince görev durdurulur.
            if let Err(e) = uygulama_tx.send(p).await {
                log::debug!("Tailscale: uygulama TUN'una yazılamadı: {e}");
            }
        }
    })
    .abort_handle();
    // Mullvad tünel MTU'su: Tailscale'in dış paketi bu tünelden geçer (iç sınır ve MSS buradan). TUN MTU'su
    // değişince (Mullvad'ın MTU tespiti) güncellenir.
    let mut izleyici = rx.mtu();
    let mm = m.clone();
    let mtu_gorevi = tokio::spawn(async move {
        loop {
            mm.mtu(izleyici.get());
            izleyici.wait().await;
        }
    })
    .abort_handle();
    let no = m.yeni_sargi();
    let bagli = Bagli {
        kayit: Kayit { motor: m.clone(), no },
        uygulama: utx,
        mullvad4: mullvad4.map(|a| a.octets()),
        mullvad6: mullvad6.map(|a| a.octets()),
        acik: false,
    };
    (
        SarTx { ic: tx, _kayit: Some(Kayit { motor: m, no }), gorevler: vec![yazici, mtu_gorevi] },
        SarRx { ic: rx, motor: Some(bagli), cikti: Vec::with_capacity(64), cevap: Box::new([0; 1500]) },
    )
}

impl<S> Drop for SarTx<S> {
    fn drop(&mut self) {
        for g in self.gorevler.drain(..) {
            g.abort();
        }
    }
}

impl<S: IpSend> IpSend for SarTx<S> {
    #[inline]
    async fn send(&mut self, p: Packet<Ip>) -> io::Result<()> {
        self.ic.send(p).await
    }
}

#[inline]
fn isle(m: &Motor, u: &mpsc::Sender<Packet<Ip>>, cevap: &mut [u8; 1500], cikti: &mut Vec<Packet<Ip>>, p: Packet<Ip>) {
    match sinifla(p.as_bytes()) {
        Sinif::Diger => cikti.push(p),
        Sinif::Tailnet => {
            let mut b = p.into_bytes();
            m.giden(&mut b);
        }
        Sinif::Dns => dns(m, u, cevap, cikti, p),
    }
}

#[cold]
fn dns(m: &Motor, u: &mpsc::Sender<Packet<Ip>>, cevap: &mut [u8; 1500], cikti: &mut Vec<Packet<Ip>>, p: Packet<Ip>) {
    match crate::dns::yerel_cevap(p.as_bytes(), &m.adlar(), &mut cevap[..]) {
        Some(n) => {
            if let Ok(ip) = Packet::copy_from(&cevap[..n]).try_into_ip() {
                let _ = u.try_send(ip);
            }
        }
        // Çözücünün adresi tailnet aralığında: eşimizse ona, değilse Mullvad'ın engelleyici çözücüsü.
        None if p.as_bytes()[0] >> 4 == 4 && m.es_adresi(p.as_bytes()[16..20].try_into().expect("4 bayt")) => {
            let mut b = p.into_bytes();
            m.giden(&mut b);
        }
        None => cikti.push(p),
    }
}

impl<R: IpRecv> IpRecv for SarRx<R> {
    async fn recv<'a>(&'a mut self, pool: &mut PacketBufPool) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let SarRx { ic, motor, cikti, cevap } = self;
        cikti.clear();
        loop {
            match motor.as_mut() {
                Some(b) => {
                    let paketler = match ic.recv(pool).await {
                        Ok(p) => p,
                        Err(e) => {
                            b.dur();
                            return Err(e);
                        }
                    };
                    for p in paketler {
                        if !b.acik && yol_kaniti(p.as_bytes()) {
                            b.ac();
                        }
                        isle(&b.kayit.motor, &b.uygulama, cevap, cikti, p);
                    }
                }
                None => cikti.extend(ic.recv(pool).await?),
            }
            if !cikti.is_empty() {
                return Ok(cikti.drain(..));
            }
        }
    }

    fn mtu(&self) -> MtuWatcher {
        self.ic.mtu()
    }
}
