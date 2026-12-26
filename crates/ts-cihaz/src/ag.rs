//! Tailnet adres aralıkları ve paket sınıflandırması. Tailnet dışı pakete iş: sürüm + hedef maskesi
//! (UDP/53 için bir karşılaştırma daha).

/// Tailscale IPv4: 100.64.0.0/10 (CGNAT aralığı; Tailscale adresleri buradan dağıtır).
#[inline]
pub fn tailnet_v4(a: [u8; 4]) -> bool {
    a[0] == 100 && a[1] & 0xc0 == 64
}

/// Mullvad'ın içerik engelleyen DNS çözücüleri tünelde 100.64.0.<bitler> (6 bit): tailnet aralığıyla çakışır.
#[inline]
fn mullvad_dns_v4(a: [u8; 4]) -> bool {
    a[0] == 100 && a[1] == 64 && a[2] == 0 && a[3] < 64
}

/// Tailscale IPv6: fd7a:115c:a1e0::/48.
#[inline]
pub fn tailnet_v6(a: &[u8]) -> bool {
    a.len() >= 6 && a[..6] == [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sinif {
    /// Hedef tailnet'te: ts-motor'a.
    Tailnet,
    /// UDP/53 (ilk parça): yerel DNS'e bakılır, bizim adımız değilse aynen Mullvad'a. Mullvad'ın engelleyici
    /// çözücülerine (100.64.0.0/26) UDP ya da TCP/53 de buraya düşer; adres bir eşinse motora gider.
    Dns,
    /// Aynen Mullvad'a.
    Diger,
}

/// Uygulamadan çıkan paketin sınıfı. Değiştirmez.
#[inline]
pub fn sinifla(p: &[u8]) -> Sinif {
    match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 => {
            let hedef = [p[16], p[17], p[18], p[19]];
            if tailnet_v4(hedef) {
                if mullvad_dns_v4(hedef) && matches!(p[9], 6 | 17) && dns_v4(p) { Sinif::Dns } else { Sinif::Tailnet }
            } else if p[9] == 17 && dns_v4(p) {
                Sinif::Dns
            } else {
                Sinif::Diger
            }
        }
        Some(6) if p.len() >= 40 => {
            if tailnet_v6(&p[24..40]) {
                Sinif::Tailnet
            } else if p[6] == 17 && p.len() >= 48 && p[42..44] == [0, 53] {
                Sinif::Dns
            } else {
                Sinif::Diger
            }
        }
        _ => Sinif::Diger,
    }
}

#[inline]
fn dns_v4(p: &[u8]) -> bool {
    let ihl = usize::from(p[0] & 0x0f) * 4;
    // ilk parça (ofset 0) ve portlar sığıyor (UDP ve TCP'de aynı yerde)
    u16::from_be_bytes([p[6], p[7]]) & 0x1fff == 0 && p.len() >= ihl + 8 && p[ihl + 2..ihl + 4] == [0, 53]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_sinirlar() {
        assert!(tailnet_v4([100, 64, 0, 0]));
        assert!(tailnet_v4([100, 100, 100, 100]));
        assert!(tailnet_v4([100, 127, 255, 255]));
        assert!(!tailnet_v4([100, 63, 255, 255]));
        assert!(!tailnet_v4([100, 128, 0, 0]));
        assert!(!tailnet_v4([10, 64, 0, 1]));
    }

    #[test]
    fn v6_sinirlar() {
        let mut a = [0u8; 16];
        a[..6].copy_from_slice(&[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]);
        assert!(tailnet_v6(&a));
        a[5] = 0xe1;
        assert!(!tailnet_v6(&a));
    }

    #[test]
    fn siniflar() {
        let mut p = [0u8; 28];
        p[0] = 0x45;
        p[9] = 17;
        p[16..20].copy_from_slice(&[100, 101, 2, 3]);
        assert_eq!(sinifla(&p), Sinif::Tailnet);
        p[16..20].copy_from_slice(&[10, 64, 0, 1]);
        p[22..24].copy_from_slice(&[0, 53]);
        assert_eq!(sinifla(&p), Sinif::Dns);
        p[6] = 0x00;
        p[7] = 0x10; // parça ofseti ≠ 0
        assert_eq!(sinifla(&p), Sinif::Diger);
        p[7] = 0;
        p[9] = 6;
        assert_eq!(sinifla(&p), Sinif::Diger);
        assert_eq!(sinifla(&[]), Sinif::Diger);
    }
}
