//! Mullvad içinde isteğe bağlı Tailscale. Mullvad'a dokunan tek yer: [`sar`] (GotaTun cihazına giden TUN
//! çiftini sarar). Tasarım: docs/superpowers/specs/2026-11-28-ts-motor-tasarim.md
#![forbid(unsafe_code)]

pub mod ag;
pub mod boyut;
pub mod dns;
pub mod motor;
pub mod nat;
pub mod olay;
pub mod sargi;
pub mod servis;
mod tunel;

use gotatun::tun::{IpRecv, IpSend};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};

/// Süreç geneli motor. Tünel yeniden bağlanınca yeni sargı aynı motoru alır; ts-motor süreci (açıksa) tünel
/// yokken dondurulur, kısa sürede aynı adresle dönerse sürer.
static MOTOR: RwLock<Option<Arc<motor::Motor>>> = RwLock::new(None);

/// Yeni motoru kurar (Uyku); varsa eskisini durdurur ve onun tünelini devralır (sargı eski motoru tutsa da yenisi
/// tünelin gittiğini öğrenir).
pub fn baslat(ayar: motor::MotorAyar) -> Arc<motor::Motor> {
    let mut m = MOTOR.write().expect("kilit");
    let yeni = motor::Motor::devral(ayar, m.as_deref());
    if let Some(eski) = m.replace(yeni.clone()) {
        eski.kapat();
    }
    yeni
}

/// Mullvad kancası: tünel indirilmeden hemen önce. ts-motor bu çağrı dönmeden dondurulur (GotaTun sargıyı arka
/// planda, tünel indikten sonra da bırakabilir).
pub fn tunel_kapaniyor() {
    if let Some(m) = motor() {
        m.tunel_kapaniyor();
    }
}

pub fn durdur() {
    if let Some(eski) = MOTOR.write().expect("kilit").take() {
        eski.kapat();
    }
}

pub fn motor() -> Option<Arc<motor::Motor>> {
    MOTOR.read().expect("kilit").clone()
}

/// Mullvad kancası: `let (tx, rx) = ts_cihaz::sar(tx, rx, tun_dev, source_v4, source_v6);`
/// Motor yoksa saydam.
pub fn sar<S: IpSend, W: IpSend, R: IpRecv>(
    tx: S,
    rx: R,
    uygulama_tx: W,
    mullvad4: Option<Ipv4Addr>,
    mullvad6: Option<Ipv6Addr>,
) -> (sargi::SarTx<S>, sargi::SarRx<R>) {
    sargi::sar_ile(motor(), tx, rx, uygulama_tx, mullvad4, mullvad6)
}
