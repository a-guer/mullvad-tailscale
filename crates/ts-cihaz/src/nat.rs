//! Yerinde NAT: uygulamaların paketleri Mullvad TUN adresinden (10.x / fc00:…) çıkar; tailnet'e giderken
//! kaynak Tailscale adresine, dönüşte hedef geri Mullvad adresine çevrilir. Sağlama toplamları artımlı
//! (RFC 1624); TCP SYN'de MSS, iç sınıra göre kısılır (`ic_sinir`). Tahsis yok.

/// Tailscale TUN MTU'su (ts-motor ile aynı): iç paket bundan büyük olamaz.
pub const MTU: u16 = 1280;
/// Dış sarma payı, en kötü durum: IPv6 dış başlık 40 + UDP 8 + WireGuard 32.
pub const DIS_PAY: u16 = 80;
/// Mullvad tünel MTU'su bilinmiyorsa: Mullvad'ın en düşüğü.
pub const VARSAYILAN_MULLVAD_MTU: u16 = 1280;
/// İç sınırın alt ucu (IPv4'ün garanti ettiği en küçük paket).
const EN_AZ: u16 = 576;

/// Tailscale'in dış (WireGuard/UDP) paketi Mullvad tünelinden geçer: tünelde bölünmemesi için iç paketin
/// en büyük boyu. Bölünen dış paketlerin parçaları yolda düşebiliyor (Udp2Tcp, relay NAT'ı): büyük
/// aktarımlar takılır.
pub const fn ic_sinir(mullvad_mtu: u16) -> u16 {
    let s = mullvad_mtu.saturating_sub(DIS_PAY);
    if s < EN_AZ {
        EN_AZ
    } else if s > MTU {
        MTU
    } else {
        s
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Adresler {
    pub mullvad4: Option<[u8; 4]>,
    pub mullvad6: Option<[u8; 16]>,
    pub ts4: Option<[u8; 4]>,
    pub ts6: Option<[u8; 16]>,
    /// İç paketin en büyük boyu (`ic_sinir`): TCP MSS buna göre kısılır.
    pub ic_sinir: u16,
}

impl Default for Adresler {
    fn default() -> Self {
        Adresler { mullvad4: None, mullvad6: None, ts4: None, ts6: None, ic_sinir: ic_sinir(VARSAYILAN_MULLVAD_MTU) }
    }
}

impl Adresler {
    /// IPv4 iç TCP MSS'i (IP 20 + TCP 20).
    pub const fn mss4(&self) -> u16 {
        self.ic_sinir - 40
    }
    /// IPv6 iç TCP MSS'i (IP 40 + TCP 20).
    pub const fn mss6(&self) -> u16 {
        self.ic_sinir - 60
    }
}

/// Uygulama → tailnet: kaynak Mullvad adresi olmalı; Tailscale adresiyle değiştirilir. false: düşür.
pub fn giden(p: &mut [u8], a: &Adresler) -> bool {
    match p.first().map(|b| b >> 4) {
        Some(4) => match (a.mullvad4, a.ts4) {
            (Some(m), Some(t)) => cevir4(p, 12, m, t, a.mss4(), false),
            _ => false,
        },
        Some(6) => match (a.mullvad6, a.ts6) {
            (Some(m), Some(t)) => cevir6(p, 8, &m, &t, a.mss6(), false),
            _ => false,
        },
        _ => false,
    }
}

/// Tailnet → uygulama: hedef Tailscale adresi olmalı; Mullvad adresiyle değiştirilir. `gelen_kapali`:
/// dışarıdan yeni TCP bağlantısı (SYN, ACK'siz) düşer (telefon). false: düşür.
pub fn gelen(p: &mut [u8], a: &Adresler, gelen_kapali: bool) -> bool {
    match p.first().map(|b| b >> 4) {
        Some(4) => match (a.ts4, a.mullvad4) {
            (Some(t), Some(m)) => cevir4(p, 16, t, m, a.mss4(), gelen_kapali),
            _ => false,
        },
        Some(6) => match (a.ts6, a.mullvad6) {
            (Some(t), Some(m)) => cevir6(p, 24, &t, &m, a.mss6(), gelen_kapali),
            _ => false,
        },
        _ => false,
    }
}

/// Taşıma katmanı: (protokol, başlangıç, sağlama toplamı ofseti) ya da yok (parça, kısa, bilinmeyen).
struct Tasima {
    proto: u8,
    bas: usize,
}

fn cevir4(p: &mut [u8], konum: usize, eski: [u8; 4], yeni: [u8; 4], mss: u16, syn_dusur: bool) -> bool {
    if p.len() < 20 {
        return false;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    let toplam = usize::from(u16::from_be_bytes([p[2], p[3]]));
    if ihl < 20 || toplam < ihl || toplam > p.len() || p[konum..konum + 4] != eski {
        return false;
    }
    let p = &mut p[..toplam];
    let ilk_parca = u16::from_be_bytes([p[6], p[7]]) & 0x1fff == 0;
    let t = ilk_parca.then_some(Tasima { proto: p[9], bas: ihl });
    tasima_isle(p, t, konum, &eski, &yeni, mss, syn_dusur, |p, e, y| {
        let s = guncelle(u16::from_be_bytes([p[10], p[11]]), e, y);
        p[10..12].copy_from_slice(&s.to_be_bytes());
    })
}

fn cevir6(p: &mut [u8], konum: usize, eski: &[u8; 16], yeni: &[u8; 16], mss: u16, syn_dusur: bool) -> bool {
    if p.len() < 40 || p[konum..konum + 16] != eski[..] {
        return false;
    }
    let toplam = 40 + usize::from(u16::from_be_bytes([p[4], p[5]]));
    if toplam > p.len() {
        return false;
    }
    let p = &mut p[..toplam];
    let t = tasima6(p);
    tasima_isle(p, t, konum, eski, yeni, mss, syn_dusur, |_, _, _| {})
}

/// IPv6 uzantı başlıklarını yürür (sınırlı); parçalı (ofset ≠ 0) ise taşıma yok.
fn tasima6(p: &[u8]) -> Option<Tasima> {
    let (mut nh, mut off) = (p[6], 40usize);
    for _ in 0..8 {
        match nh {
            6 | 17 | 58 => return Some(Tasima { proto: nh, bas: off }),
            0 | 43 | 60 => {
                let uz = (usize::from(*p.get(off + 1)?) + 1) * 8;
                nh = *p.get(off)?;
                off += uz;
            }
            44 => {
                let fo = u16::from_be_bytes([*p.get(off + 2)?, *p.get(off + 3)?]) >> 3;
                if fo != 0 {
                    return None;
                }
                nh = *p.get(off)?;
                off += 8;
            }
            _ => return None,
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn tasima_isle(
    p: &mut [u8],
    t: Option<Tasima>,
    konum: usize,
    eski: &[u8],
    yeni: &[u8],
    mss: u16,
    syn_dusur: bool,
    ip_saglama: impl Fn(&mut [u8], &[u8], &[u8]),
) -> bool {
    if let Some(Tasima { proto, bas }) = t {
        // (sağlama ofseti, sıfır "yok" mu)
        let saglama = match proto {
            6 if p.len() >= bas + 20 => Some((bas + 16, false)),
            17 if p.len() >= bas + 8 => Some((bas + 6, true)),
            58 if p.len() >= bas + 4 => Some((bas + 2, false)),
            _ => None,
        };
        if proto == 6 && p.len() >= bas + 20 {
            let bayrak = p[bas + 13];
            if syn_dusur && bayrak & 0x12 == 0x02 {
                return false;
            }
            if bayrak & 0x02 != 0 {
                mss_kis(p, bas, mss);
            }
        }
        if let Some((s, sifir_yok)) = saglama {
            let eskis = u16::from_be_bytes([p[s], p[s + 1]]);
            if !(sifir_yok && eskis == 0) {
                let mut yenis = guncelle(eskis, eski, yeni);
                if proto == 17 && yenis == 0 {
                    yenis = 0xffff;
                }
                p[s..s + 2].copy_from_slice(&yenis.to_be_bytes());
            }
        }
    }
    ip_saglama(p, eski, yeni);
    p[konum..konum + yeni.len()].copy_from_slice(yeni);
    true
}

/// TCP SYN'deki MSS seçeneği `sinir`dan büyükse kısar (sağlama toplamı artımlı).
fn mss_kis(p: &mut [u8], tcp: usize, sinir: u16) {
    let doff = usize::from(p[tcp + 12] >> 4) * 4;
    let son = (tcp + doff).min(p.len());
    let mut i = tcp + 20;
    while i < son {
        match p[i] {
            0 => return,
            1 => i += 1,
            k => {
                let Some(&uz) = p.get(i + 1) else { return };
                let uz = usize::from(uz);
                if uz < 2 || i + uz > son {
                    return;
                }
                if k == 2 && uz == 4 {
                    let deger = u16::from_be_bytes([p[i + 2], p[i + 3]]);
                    if deger > sinir {
                        hizali_yaz(p, tcp + 16, i + 2, &sinir.to_be_bytes());
                    }
                    return;
                }
                i += uz;
            }
        }
    }
}

/// `yer`e `yeni`yi yazar, `saglama`daki toplamı 16 bitlik hizalı pencere üzerinden günceller (seçenek
/// tek ofsette olabilir; taşıma başlığı her zaman çift ofsette başlar).
fn hizali_yaz(p: &mut [u8], saglama: usize, yer: usize, yeni: &[u8]) {
    let bas = yer & !1;
    let son = (yer + yeni.len() + 1) & !1;
    if son > p.len() {
        return;
    }
    let n = son - bas;
    if n > 8 {
        return;
    }
    let (mut eski, mut simdi) = ([0u8; 8], [0u8; 8]);
    eski[..n].copy_from_slice(&p[bas..son]);
    p[yer..yer + yeni.len()].copy_from_slice(yeni);
    simdi[..n].copy_from_slice(&p[bas..son]);
    let s = guncelle(u16::from_be_bytes([p[saglama], p[saglama + 1]]), &eski[..n], &simdi[..n]);
    p[saglama..saglama + 2].copy_from_slice(&s.to_be_bytes());
}

/// RFC 1624 (3): HC' = ~(~HC + ~m + m'). `eski`/`yeni` aynı, çift uzunlukta.
#[inline]
pub fn guncelle(hc: u16, eski: &[u8], yeni: &[u8]) -> u16 {
    let mut s = u32::from(!hc);
    for (e, y) in eski.as_chunks().0.iter().zip(yeni.as_chunks().0) {
        s += u32::from(!u16::from_be_bytes(*e));
        s += u32::from(u16::from_be_bytes(*y));
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// Tam sağlama toplamı (başlangıç toplamına eklenir): DNS cevabı kurarken ve testlerde.
pub fn toplam(baslangic: u32, b: &[u8]) -> u32 {
    let mut s = baslangic;
    let (ciftler, kalan) = b.as_chunks();
    for c in ciftler {
        s += u32::from(u16::from_be_bytes(*c));
    }
    if let [son] = kalan {
        s += u32::from(*son) << 8;
    }
    s
}

pub fn katla(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    pub const M4: [u8; 4] = [10, 64, 0, 7];
    pub const T4: [u8; 4] = [100, 101, 102, 103];
    pub const M6: [u8; 16] = [0xfc, 0, 0xbb, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    pub const T6: [u8; 16] = [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0x64, 0x65, 0x66, 0x67];
    pub const ES4: [u8; 4] = [100, 64, 0, 1];
    pub const ES6: [u8; 16] = [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    pub fn adresler() -> Adresler {
        Adresler { mullvad4: Some(M4), mullvad6: Some(M6), ts4: Some(T4), ts6: Some(T6), ..Adresler::default() }
    }

    /// Geçerli sağlama toplamlı IPv4 paketi.
    pub fn paket4(src: [u8; 4], dst: [u8; 4], proto: u8, tasima: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20 + tasima.len()];
        p[0] = 0x45;
        let uz = p.len() as u16;
        p[2..4].copy_from_slice(&uz.to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..].copy_from_slice(tasima);
        let s = katla(toplam(0, &p[..20]));
        p[10..12].copy_from_slice(&s.to_be_bytes());
        tasima_saglama4(&mut p);
        p
    }

    pub fn paket6(src: [u8; 16], dst: [u8; 16], proto: u8, tasima: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 40 + tasima.len()];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(tasima.len() as u16).to_be_bytes());
        p[6] = proto;
        p[7] = 64;
        p[8..24].copy_from_slice(&src);
        p[24..40].copy_from_slice(&dst);
        p[40..].copy_from_slice(tasima);
        tasima_saglama6(&mut p);
        p
    }

    fn saglama_ofseti(proto: u8) -> Option<usize> {
        match proto {
            6 => Some(16),
            17 => Some(6),
            58 => Some(2),
            1 => Some(2),
            _ => None,
        }
    }

    fn tasima_saglama4(p: &mut [u8]) {
        let proto = p[9];
        let Some(o) = saglama_ofseti(proto) else { return };
        if p.len() < 20 + o + 2 {
            return;
        }
        p[20 + o..20 + o + 2].fill(0);
        let mut s = 0;
        if proto != 1 {
            s = toplam(s, &p[12..20]);
            s += u32::from(proto) + (p.len() as u32 - 20);
        }
        let mut v = katla(toplam(s, &p[20..]));
        if proto == 17 && v == 0 {
            v = 0xffff;
        }
        p[20 + o..20 + o + 2].copy_from_slice(&v.to_be_bytes());
    }

    fn tasima_saglama6(p: &mut [u8]) {
        let proto = p[6];
        let Some(o) = saglama_ofseti(proto) else { return };
        if p.len() < 40 + o + 2 {
            return;
        }
        p[40 + o..40 + o + 2].fill(0);
        let mut s = toplam(0, &p[8..40]);
        s += u32::from(proto) + (p.len() as u32 - 40);
        let mut v = katla(toplam(s, &p[40..]));
        if proto == 17 && v == 0 {
            v = 0xffff;
        }
        p[40 + o..40 + o + 2].copy_from_slice(&v.to_be_bytes());
    }

    /// Paketin sağlama toplamları doğru mu (yeniden hesaplayıp karşılaştırır).
    pub fn saglam(p: &[u8]) -> bool {
        let mut q = p.to_vec();
        if p[0] >> 4 == 4 {
            q[10..12].fill(0);
            let s = katla(toplam(0, &q[..20]));
            q[10..12].copy_from_slice(&s.to_be_bytes());
            if q[9] == 17 && p[26..28] == [0, 0] {
                return q[..20] == p[..20];
            }
            tasima_saglama4(&mut q);
        } else {
            tasima_saglama6(&mut q);
        }
        q == p
    }

    fn tcp_syn(mss: Option<u16>, nop_once: bool) -> Vec<u8> {
        let mut opt = Vec::new();
        if nop_once {
            opt.push(1);
        }
        if let Some(m) = mss {
            opt.extend_from_slice(&[2, 4]);
            opt.extend_from_slice(&m.to_be_bytes());
        }
        while opt.len() % 4 != 0 {
            opt.push(0);
        }
        let mut t = vec![0u8; 20 + opt.len()];
        t[0..2].copy_from_slice(&40000u16.to_be_bytes());
        t[2..4].copy_from_slice(&443u16.to_be_bytes());
        t[12] = (((20 + opt.len()) / 4) as u8) << 4;
        t[13] = 0x02;
        t[20..].copy_from_slice(&opt);
        t
    }

    fn mss_oku(p: &[u8], tcp: usize) -> Option<u16> {
        let doff = usize::from(p[tcp + 12] >> 4) * 4;
        let mut i = tcp + 20;
        while i < tcp + doff {
            match p[i] {
                0 => return None,
                1 => i += 1,
                2 => return Some(u16::from_be_bytes([p[i + 2], p[i + 3]])),
                _ => i += usize::from(p[i + 1]),
            }
        }
        None
    }

    #[test]
    fn udp4_gidis_donus() {
        let a = adresler();
        let mut p = paket4(M4, ES4, 17, &[0x9c, 0x40, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4]);
        let ilk = p.clone();
        assert!(giden(&mut p, &a));
        assert_eq!(p[12..16], T4);
        assert!(saglam(&p));
        // dönüş: eş → bize
        let mut d = paket4(ES4, T4, 17, &[0, 53, 0x9c, 0x40, 0, 12, 0, 0, 9, 9, 9, 9]);
        assert!(gelen(&mut d, &a, false));
        assert_eq!(d[16..20], M4);
        assert!(saglam(&d));
        assert_ne!(ilk, p);
    }

    #[test]
    fn udp4_sagkamasiz_sifir_kalir() {
        let a = adresler();
        let mut p = paket4(M4, ES4, 17, &[0x9c, 0x40, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4]);
        p[26..28].fill(0);
        assert!(giden(&mut p, &a));
        assert_eq!(p[26..28], [0, 0]);
        assert!(saglam(&p));
    }

    #[test]
    fn yanlis_kaynak_duser() {
        let a = adresler();
        let mut p = paket4([10, 64, 0, 8], ES4, 17, &[0; 8]);
        assert!(!giden(&mut p, &a));
        let mut d = paket4(ES4, [100, 64, 9, 9], 17, &[0; 8]);
        assert!(!gelen(&mut d, &a, false));
    }

    #[test]
    fn adres_bilinmiyorsa_duser() {
        let mut p = paket4(M4, ES4, 17, &[0; 8]);
        assert!(!giden(&mut p, &Adresler::default()));
    }

    #[test]
    fn tcp_mss_kisilir_ve_syn_kapali() {
        let a = adresler();
        for nop in [false, true] {
            let mut p = paket4(M4, ES4, 6, &tcp_syn(Some(1460), nop));
            assert!(giden(&mut p, &a));
            assert_eq!(mss_oku(&p, 20), Some(1160), "nop={nop}");
            assert!(saglam(&p), "nop={nop}");
        }
        let mut p = paket4(M4, ES4, 6, &tcp_syn(Some(1000), false));
        assert!(giden(&mut p, &a));
        assert_eq!(mss_oku(&p, 20), Some(1000));
        // gelen SYN: telefonda düşer, değilse geçer
        let mut s = paket4(ES4, T4, 6, &tcp_syn(Some(1460), false));
        assert!(!gelen(&mut s.clone(), &a, true));
        assert!(gelen(&mut s, &a, false));
        assert!(saglam(&s));
        // SYN-ACK (bizim bağlantımızın cevabı) telefonda da geçer
        let mut sa = tcp_syn(Some(1460), false);
        sa[13] = 0x12;
        let mut sa = paket4(ES4, T4, 6, &sa);
        assert!(gelen(&mut sa, &a, true));
        assert_eq!(mss_oku(&sa, 20), Some(1160));
        assert!(saglam(&sa));
    }

    #[test]
    fn icmp4_yalniz_ip_saglamasi() {
        let a = adresler();
        let mut p = paket4(M4, ES4, 1, &[8, 0, 0, 0, 0x12, 0x34, 0, 1, 7, 7]);
        let icmp = p[20..].to_vec();
        assert!(giden(&mut p, &a));
        assert_eq!(p[20..], icmp[..]);
        assert!(saglam(&p));
    }

    #[test]
    fn v6_udp_tcp_icmp() {
        let a = adresler();
        let mut u = paket6(M6, ES6, 17, &[0x9c, 0x40, 0, 80, 0, 12, 0, 0, 1, 2, 3, 4]);
        assert!(giden(&mut u, &a));
        assert_eq!(u[8..24], T6);
        assert!(saglam(&u));
        let mut t = paket6(M6, ES6, 6, &tcp_syn(Some(1440), true));
        assert!(giden(&mut t, &a));
        assert_eq!(mss_oku(&t, 40), Some(1140));
        assert!(saglam(&t));
        let mut i = paket6(ES6, T6, 58, &[129, 0, 0, 0, 0, 1, 0, 2, 5, 5]);
        assert!(gelen(&mut i, &a, true));
        assert_eq!(i[24..40], M6);
        assert!(saglam(&i));
    }

    #[test]
    fn parca4_tasimaya_dokunmaz() {
        let a = adresler();
        let mut p = paket4(M4, ES4, 17, &[1, 2, 3, 4, 5, 6, 7, 8]);
        p[6..8].copy_from_slice(&0x0010u16.to_be_bytes()); // ofset 16*8
        let s = katla(toplam(0, &{
            let mut h = p[..20].to_vec();
            h[10..12].fill(0);
            h
        }));
        p[10..12].copy_from_slice(&s.to_be_bytes());
        let yuk = p[20..].to_vec();
        assert!(giden(&mut p, &a));
        assert_eq!(p[20..], yuk[..]);
        let mut h = p[..20].to_vec();
        let v = u16::from_be_bytes([h[10], h[11]]);
        h[10..12].fill(0);
        assert_eq!(katla(toplam(0, &h)), v);
    }

    #[test]
    fn bozuk_uzunluk_duser() {
        let a = adresler();
        let mut p = paket4(M4, ES4, 17, &[0; 8]);
        p[2..4].copy_from_slice(&999u16.to_be_bytes());
        assert!(!giden(&mut p, &a));
        assert!(!giden(&mut [0x45, 0, 0], &a));
    }

    #[test]
    fn mss_mullvad_mtusundan() {
        for (mtu, m4, m6) in [(1280, 1160, 1140), (1326, 1206, 1186), (1380, 1240, 1220), (1500, 1240, 1220)] {
            let a = Adresler { ic_sinir: ic_sinir(mtu), ..adresler() };
            for (yon, s, syn) in [("giden", true, 0x02u8), ("gelen", false, 0x12)] {
                let mut t = tcp_syn(Some(1460), false);
                t[13] = syn;
                let mut p4 = if s { paket4(M4, ES4, 6, &t) } else { paket4(ES4, T4, 6, &t) };
                assert!(if s { giden(&mut p4, &a) } else { gelen(&mut p4, &a, false) });
                assert_eq!(mss_oku(&p4, 20), Some(m4), "{yon} v4 mtu={mtu}");
                assert!(saglam(&p4));
                let mut p6 = if s { paket6(M6, ES6, 6, &t) } else { paket6(ES6, T6, 6, &t) };
                assert!(if s { giden(&mut p6, &a) } else { gelen(&mut p6, &a, false) });
                assert_eq!(mss_oku(&p6, 40), Some(m6), "{yon} v6 mtu={mtu}");
                assert!(saglam(&p6));
            }
        }
        // MTU değişimi bir sonraki SYN'e yansır; varsayılan en kötü durum.
        assert_eq!(Adresler::default().ic_sinir, 1200);
        assert_eq!(ic_sinir(0), 576);
    }

    proptest! {
        #[test]
        fn dis_paket_bolunmez(mtu in 1280u16..=9000) {
            let a = Adresler { ic_sinir: ic_sinir(mtu), ..adresler() };
            prop_assert!(a.ic_sinir <= MTU);
            prop_assert!(u32::from(a.mss4()) + 40 + 80 <= u32::from(mtu));
            prop_assert!(u32::from(a.mss6()) + 60 + 80 <= u32::from(mtu));
        }

        #[test]
        fn gidis_donus_ozdes_ve_saglam(proto in prop::sample::select(vec![1u8, 6, 17]), yuk in prop::collection::vec(any::<u8>(), 20..200)) {
            let a = adresler();
            let mut t = yuk.clone();
            if proto == 6 {
                t[12] = 0x50;
                t[13] &= !0x02; // SYN değil: MSS dokunulmaz, gidiş-dönüş özdeş
            }
            if proto == 17 {
                let n = t.len() as u16;
                t[4..6].copy_from_slice(&n.to_be_bytes());
            }
            let ilk = paket4(M4, ES4, proto, &t);
            let mut p = ilk.clone();
            prop_assert!(giden(&mut p, &a));
            prop_assert!(saglam(&p));
            // aynı paketi geri çevir (kaynak T4 → hedef konumunda değil; doğrudan ters NAT'ı sına)
            let mut ters = p.clone();
            prop_assert!(cevir4(&mut ters, 12, T4, M4, a.mss4(), false));
            prop_assert_eq!(ters, ilk);
        }

        #[test]
        fn rastgele_bayt_panik_yok(p in prop::collection::vec(any::<u8>(), 0..120)) {
            let a = adresler();
            let mut q = p.clone();
            let _ = giden(&mut q, &a);
            let mut q = p;
            let _ = gelen(&mut q, &a, true);
        }
    }
}
