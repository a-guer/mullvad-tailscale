//! İç sınırı (`nat::ic_sinir`) aşan, tailnet'e giden paketler. Dışarıda (Mullvad tünelinde) bölünmeye
//! bırakılmaz, bir yönlendirici gibi davranılır:
//! - IPv4, DF bitli (TCP, QUIC, çoğu UDP): uygulamaya ICMP "Fragmentation Needed" (tip 3 kod 4, MTU = iç
//!   sınır) döner, paket düşer; işletim sistemi yol MTU'sunu öğrenip küçük gönderir.
//! - IPv4, DF'siz: iç sınıra göre parçalanır (parçaları karşı uç birleştirir).
//! - IPv6: dokunulmaz. İç paket en çok 1280 (Tailscale MTU'su = IPv6 alt sınırı); işletim sistemleri 1280'den
//!   küçük "Packet Too Big"i yok sayar, yani bildirmek paketi yalnız düşürür. IPv6 TCP, MSS ile korunur.
use crate::nat::{katla, toplam};

#[derive(Debug, PartialEq, Eq)]
pub enum Karar {
    /// Sınır içinde ya da dokunulmayan paket: aynen gider.
    Gec,
    /// `cevap[..n]`: uygulamaya yazılacak ICMP; paket düşer.
    Icmp(usize),
    /// Paket yerine bu parçalar gider.
    Parcalar(Vec<Vec<u8>>),
}

/// ICMP cevabında özgün paketten en çok bu kadarı (toplam ≤ 576, RFC 1812).
const ALINTI: usize = 576 - 28;

/// `p`: uygulamadan tailnet'e giden paket (NAT'tan önce). `cevap` en az 576 bayt.
pub fn karar(p: &[u8], sinir: u16, cevap: &mut [u8]) -> Karar {
    if p.first().map(|b| b >> 4) != Some(4) || p.len() < 20 {
        return Karar::Gec;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    let toplam_uz = usize::from(u16::from_be_bytes([p[2], p[3]]));
    let sinir = usize::from(sinir);
    if toplam_uz <= sinir || ihl < 20 || toplam_uz < ihl || toplam_uz > p.len() || ihl + 8 > sinir {
        return Karar::Gec;
    }
    let p = &p[..toplam_uz];
    if p[6] & 0x40 != 0 {
        return Karar::Icmp(frag_gerekli(p, sinir as u16, cevap));
    }
    Karar::Parcalar(bol(p, ihl, sinir))
}

/// ICMP tip 3 kod 4: kaynağı özgün hedef (yol üstündeki "yönlendirici" o), hedefi özgün kaynak.
fn frag_gerekli(p: &[u8], mtu: u16, cevap: &mut [u8]) -> usize {
    let alinti = p.len().min(ALINTI);
    let n = 20 + 8 + alinti;
    let c = &mut cevap[..n];
    c.fill(0);
    c[0] = 0x45;
    c[2..4].copy_from_slice(&(n as u16).to_be_bytes());
    c[8] = 64;
    c[9] = 1;
    c[12..16].copy_from_slice(&p[16..20]);
    c[16..20].copy_from_slice(&p[12..16]);
    let s = katla(toplam(0, &c[..20]));
    c[10..12].copy_from_slice(&s.to_be_bytes());
    c[20] = 3;
    c[21] = 4;
    c[26..28].copy_from_slice(&mtu.to_be_bytes());
    c[28..].copy_from_slice(&p[..alinti]);
    let s = katla(toplam(0, &c[20..]));
    c[22..24].copy_from_slice(&s.to_be_bytes());
    n
}

/// IPv4 parçalama (RFC 791): yük 8'in katlarıyla bölünür; başlık (seçenekler dahil) her parçaya kopyalanır.
fn bol(p: &[u8], ihl: usize, sinir: usize) -> Vec<Vec<u8>> {
    let alan = u16::from_be_bytes([p[6], p[7]]);
    let ofset0 = usize::from(alan & 0x1fff);
    let mf0 = alan & 0x2000 != 0;
    let yuk = &p[ihl..];
    let parca = (sinir - ihl) & !7;
    let mut cikti = Vec::with_capacity(yuk.len().div_ceil(parca));
    for (i, dilim) in yuk.chunks(parca).enumerate() {
        let son = (i + 1) * parca >= yuk.len();
        let mut q = Vec::with_capacity(ihl + dilim.len());
        q.extend_from_slice(&p[..ihl]);
        q.extend_from_slice(dilim);
        q[2..4].copy_from_slice(&((ihl + dilim.len()) as u16).to_be_bytes());
        let ofset = ofset0 + i * parca / 8;
        let mf = if son { mf0 } else { true };
        let alan = (ofset as u16 & 0x1fff) | if mf { 0x2000 } else { 0 };
        q[6..8].copy_from_slice(&alan.to_be_bytes());
        q[10..12].fill(0);
        let s = katla(toplam(0, &q[..ihl]));
        q[10..12].copy_from_slice(&s.to_be_bytes());
        cikti.push(q);
    }
    cikti
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::tests::{ES4, ES6, M4, M6, paket4, paket6, saglam};
    use proptest::prelude::*;

    fn udp(n: usize) -> Vec<u8> {
        let mut t: Vec<u8> = (0..n).map(|i| i as u8).collect();
        t[0..4].copy_from_slice(&[0x9c, 0x40, 0x01, 0xbb]);
        t[4..6].copy_from_slice(&(n as u16).to_be_bytes());
        t
    }

    fn df(mut p: Vec<u8>) -> Vec<u8> {
        p[6] |= 0x40;
        p[10..12].fill(0);
        let s = katla(toplam(0, &p[..20]));
        p[10..12].copy_from_slice(&s.to_be_bytes());
        p
    }

    #[test]
    fn sinir_icinde_gecer() {
        let mut c = [0u8; 576];
        for n in [8, 500, 1200 - 28] {
            assert_eq!(karar(&df(paket4(M4, ES4, 17, &udp(n))), 1200, &mut c), Karar::Gec);
            assert_eq!(karar(&paket4(M4, ES4, 17, &udp(n)), 1200, &mut c), Karar::Gec);
        }
    }

    #[test]
    fn df_icmp_doner() {
        let mut c = [0u8; 576];
        let p = df(paket4(M4, ES4, 17, &udp(1250 - 28)));
        let Karar::Icmp(n) = karar(&p, 1200, &mut c) else { panic!("ICMP bekleniyordu") };
        let c = &c[..n];
        assert_eq!(n, 576);
        assert_eq!((c[9], c[20], c[21]), (1, 3, 4));
        assert_eq!(c[12..16], ES4, "kaynak: özgün hedef");
        assert_eq!(c[16..20], M4, "hedef: uygulama");
        assert_eq!(u16::from_be_bytes([c[26], c[27]]), 1200, "MTU");
        assert_eq!(c[28..48], p[..20], "özgün başlık");
        assert_eq!(c[48..56], p[20..28], "özgün ilk 8 bayt");
        assert_eq!(katla(toplam(0, &c[..20])), 0, "IP sağlaması");
        assert_eq!(katla(toplam(0, &c[20..])), 0, "ICMP sağlaması");
    }

    #[test]
    fn dfsiz_parcalanir() {
        let mut c = [0u8; 576];
        let p = paket4(M4, ES4, 17, &udp(3000));
        let Karar::Parcalar(ps) = karar(&p, 1200, &mut c) else { panic!("parça bekleniyordu") };
        assert_eq!(ps.len(), 3);
        let mut yuk = Vec::new();
        for (i, q) in ps.iter().enumerate() {
            assert!(q.len() <= 1200);
            assert_eq!(katla(toplam(0, &q[..20])), 0);
            let alan = u16::from_be_bytes([q[6], q[7]]);
            assert_eq!(usize::from(alan & 0x1fff) * 8, yuk.len());
            assert_eq!(alan & 0x2000 != 0, i < 2, "MF");
            assert_eq!(q[12..20], p[12..20]);
            yuk.extend_from_slice(&q[20..]);
        }
        assert_eq!(yuk, p[20..]);
    }

    #[test]
    fn ipv6_dokunulmaz() {
        let mut c = [0u8; 576];
        let p = paket6(M6, ES6, 17, &udp(1240));
        assert!(saglam(&p));
        assert_eq!(karar(&p, 1200, &mut c), Karar::Gec);
    }

    proptest! {
        /// Parçalar sınırı aşmaz, birleşince özgün yükü verir; zaten parça olan paketin ofseti/MF'si korunur.
        #[test]
        fn parcalar_birlesir(n in 1200usize..4000, sinir in 576u16..=1280, ofset in 0u16..64, mf in any::<bool>()) {
            let mut p = paket4(M4, ES4, 17, &udp(n));
            let alan = ofset | if mf { 0x2000 } else { 0 };
            p[6..8].copy_from_slice(&alan.to_be_bytes());
            let mut c = [0u8; 576];
            match karar(&p, sinir, &mut c) {
                Karar::Parcalar(ps) => {
                    let mut yuk = Vec::new();
                    for (i, q) in ps.iter().enumerate() {
                        prop_assert!(q.len() <= usize::from(sinir));
                        prop_assert_eq!(katla(toplam(0, &q[..20])), 0);
                        let a = u16::from_be_bytes([q[6], q[7]]);
                        prop_assert_eq!(usize::from(a & 0x1fff), usize::from(ofset) + yuk.len() / 8);
                        prop_assert_eq!(a & 0x2000 != 0, i + 1 < ps.len() || mf);
                        yuk.extend_from_slice(&q[20..]);
                    }
                    prop_assert_eq!(&yuk[..], &p[20..]);
                }
                Karar::Gec => prop_assert!(p.len() <= usize::from(sinir)),
                Karar::Icmp(_) => prop_assert!(false, "DF yok"),
            }
        }

        #[test]
        fn rastgele_bayt_panik_yok(p in prop::collection::vec(any::<u8>(), 0..2000), sinir in 0u16..1400) {
            let mut c = [0u8; 576];
            let _ = karar(&p, sinir, &mut c);
        }
    }
}
