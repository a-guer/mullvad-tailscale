//! Yerel DNS: tailnet adları (`sunucu.tail1234.ts.net`) ve takma son ekler (`*.ic.ornek.example` →
//! `sunucu`) cihazda cevaplanır. Ad tablosu son bilinen eş listesinden (diskte) gelir: DNS sorgusu motoru
//! uyandırmaz, ardından gelen ilk tailnet paketi uyandırır. Bizim olmayan ad aynen Mullvad'ın çözücüsüne gider.
use crate::nat::{katla, toplam};
use std::collections::HashMap;

pub const TTL: u32 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Kayit {
    pub v4: Option<[u8; 4]>,
    pub v6: Option<[u8; 16]>,
}

#[derive(Debug, Clone, Default)]
pub struct Adlar {
    adlar: HashMap<String, Kayit>,
    /// Bizim son eklerimiz (sonda nokta yok, küçük harf). Altındaki bilinmeyen ad → NXDOMAIN.
    sonekler: Vec<String>,
    /// Takma son ekler: (son ek, kayıt). Son ekin kendisi ve tüm altları aynı kayda çözülür.
    takmalar: Vec<(String, Kayit)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bulgu {
    Var(Kayit),
    Yok,
}

fn olagan(ad: &str) -> String {
    ad.trim_end_matches('.').to_ascii_lowercase()
}

fn altinda(ad: &str, sonek: &str) -> bool {
    ad == sonek || (ad.len() > sonek.len() && ad.ends_with(sonek) && ad.as_bytes()[ad.len() - sonek.len() - 1] == b'.')
}

impl Adlar {
    /// `esler`: (tam DNS adı, kayıt); `sonek`: tailnet'in MagicDNS son eki; `takmalar`: (son ek, eşin kısa adı
    /// ya da tam adı).
    pub fn kur<'a>(
        esler: impl IntoIterator<Item = (&'a str, Kayit)>,
        sonek: Option<&str>,
        takmalar: &[(String, String)],
    ) -> Adlar {
        let mut a = Adlar::default();
        for (ad, k) in esler {
            let ad = olagan(ad);
            if !ad.is_empty() {
                a.adlar.insert(ad, k);
            }
        }
        if let Some(s) = sonek.map(olagan).filter(|s| !s.is_empty()) {
            a.sonekler.push(s);
        }
        for (sonek, hedef) in takmalar {
            let hedef = olagan(hedef);
            let k = a.adlar.get(&hedef).copied().or_else(|| {
                a.adlar.iter().find(|(ad, _)| ad.split('.').next() == Some(hedef.as_str())).map(|(_, k)| *k)
            });
            let sonek = olagan(sonek);
            if let Some(k) = k {
                a.takmalar.push((sonek, k));
            } else {
                a.sonekler.push(sonek); // hedef henüz bilinmiyor: yine bizim (NXDOMAIN), internete sızmaz
            }
        }
        a
    }

    pub fn bos(&self) -> bool {
        self.adlar.is_empty() && self.sonekler.is_empty() && self.takmalar.is_empty()
    }

    pub fn v4_var(&self, a: [u8; 4]) -> bool {
        self.adlar.values().any(|k| k.v4 == Some(a))
    }

    pub fn bul(&self, ad: &str) -> Option<Bulgu> {
        if let Some(k) = self.adlar.get(ad) {
            return Some(Bulgu::Var(*k));
        }
        if let Some((_, k)) = self.takmalar.iter().find(|(s, _)| altinda(ad, s)) {
            return Some(Bulgu::Var(*k));
        }
        self.sonekler.iter().any(|s| altinda(ad, s)).then_some(Bulgu::Yok)
    }
}

/// Uygulamadan çıkan UDP/53 sorgu paketi (IPv4 ya da IPv6, tam). Bizim adımızsa cevap paketini (adresler ve
/// portlar ters) `cevap`a yazar, uzunluğu döner.
pub fn yerel_cevap(p: &[u8], adlar: &Adlar, cevap: &mut [u8]) -> Option<usize> {
    if adlar.bos() {
        return None;
    }
    let udp = match p.first()? >> 4 {
        4 => {
            if p.len() < 20 {
                return None;
            }
            let ihl = usize::from(p[0] & 0x0f) * 4;
            let toplam = usize::from(u16::from_be_bytes([p[2], p[3]]));
            if ihl < 20 || p[9] != 17 || toplam > p.len() || toplam < ihl + 8 {
                return None;
            }
            &p[ihl..toplam]
        }
        6 => {
            if p.len() < 48 || p[6] != 17 {
                return None;
            }
            let toplam = 40 + usize::from(u16::from_be_bytes([p[4], p[5]]));
            if toplam > p.len() {
                return None;
            }
            &p[40..toplam]
        }
        _ => return None,
    };
    let d = udp.get(8..)?;
    // Başlık: QR=0, opcode=0, tek soru.
    if d.len() < 12 || d[2] & 0xf8 != 0 || d[4..6] != [0, 1] {
        return None;
    }
    let mut ad_buf = [0u8; 255];
    let (ad_uz, soru_son) = ad_oku(d, 12, &mut ad_buf)?;
    let ad = std::str::from_utf8(&ad_buf[..ad_uz]).ok()?;
    let tur = u16::from_be_bytes([*d.get(soru_son)?, *d.get(soru_son + 1)?]);
    let sinif = u16::from_be_bytes([*d.get(soru_son + 2)?, *d.get(soru_son + 3)?]);
    if sinif != 1 {
        return None;
    }
    let bulgu = adlar.bul(ad)?;
    let soru = &d[12..soru_son + 4];

    // DNS cevabı (yük), IP+UDP başlığından sonra.
    let bas = if p[0] >> 4 == 4 { 28 } else { 48 };
    let mut rbuf = [0u8; 16];
    let (rcode, rlen): (u8, Option<usize>) = match bulgu {
        Bulgu::Yok => (3, None),
        Bulgu::Var(k) => match (tur, k.v4, k.v6) {
            (1, Some(a), _) => {
                rbuf[..4].copy_from_slice(&a);
                (0, Some(4))
            }
            (28, _, Some(a)) => {
                rbuf.copy_from_slice(&a);
                (0, Some(16))
            }
            _ => (0, None), // NOERROR, cevapsız (ör. HTTPS/AAAA kaydı yok)
        },
    };
    let rdata = rlen.map(|n| &rbuf[..n]);
    let yuk_uz = 12 + soru.len() + rdata.map_or(0, |r| 12 + r.len());
    let n = bas + yuk_uz;
    if cevap.len() < n {
        return None;
    }
    let y = &mut cevap[bas..n];
    y[0..2].copy_from_slice(&d[0..2]);
    y[2] = 0x84 | (d[2] & 0x01); // QR, AA, RD (sorgudan)
    y[3] = 0x80 | rcode; // RA
    y[4..6].copy_from_slice(&[0, 1]);
    y[6..8].copy_from_slice(&[0, u8::from(rdata.is_some())]);
    y[8..12].fill(0);
    y[12..12 + soru.len()].copy_from_slice(soru);
    if let Some(r) = rdata {
        let c = &mut y[12 + soru.len()..];
        c[0..2].copy_from_slice(&[0xc0, 0x0c]);
        c[2..4].copy_from_slice(&tur.to_be_bytes());
        c[4..6].copy_from_slice(&[0, 1]);
        c[6..10].copy_from_slice(&TTL.to_be_bytes());
        c[10..12].copy_from_slice(&(r.len() as u16).to_be_bytes());
        c[12..12 + r.len()].copy_from_slice(r);
    }
    ip_udp_ters(p, udp, cevap, n);
    Some(n)
}

/// Soru adını küçük harfle, noktalı biçimde okur (sıkıştırma yok: sorgularda olmaz). (uzunluk, soru türünün
/// konumu).
fn ad_oku(d: &[u8], mut i: usize, cikti: &mut [u8; 255]) -> Option<(usize, usize)> {
    let mut n = 0;
    loop {
        let uz = usize::from(*d.get(i)?);
        i += 1;
        if uz == 0 {
            return Some((n, i));
        }
        if uz > 63 || n + uz + 1 > cikti.len() {
            return None;
        }
        if n > 0 {
            cikti[n] = b'.';
            n += 1;
        }
        for &b in d.get(i..i + uz)? {
            cikti[n] = b.to_ascii_lowercase();
            n += 1;
        }
        i += uz;
    }
}

/// Sorgunun IP/UDP başlıklarını ters çevirip `cevap[..n]` için yazar (sağlama toplamları dahil).
fn ip_udp_ters(p: &[u8], udp: &[u8], cevap: &mut [u8], n: usize) {
    if p[0] >> 4 == 4 {
        let h = &mut cevap[..20];
        h.fill(0);
        h[0] = 0x45;
        h[2..4].copy_from_slice(&(n as u16).to_be_bytes());
        h[6] = 0x40; // DF
        h[8] = 64;
        h[9] = 17;
        h[12..16].copy_from_slice(&p[16..20]);
        h[16..20].copy_from_slice(&p[12..16]);
        let s = katla(toplam(0, h));
        h[10..12].copy_from_slice(&s.to_be_bytes());
        udp_yaz(cevap, 20, udp, n, toplam(0, &p[12..20]));
    } else {
        let h = &mut cevap[..40];
        h.fill(0);
        h[0] = 0x60;
        h[4..6].copy_from_slice(&((n - 40) as u16).to_be_bytes());
        h[6] = 17;
        h[7] = 64;
        h[8..24].copy_from_slice(&p[24..40]);
        h[24..40].copy_from_slice(&p[8..24]);
        udp_yaz(cevap, 40, udp, n, toplam(0, &p[8..40]));
    }
}

fn udp_yaz(cevap: &mut [u8], bas: usize, sorgu_udp: &[u8], n: usize, adres_toplami: u32) {
    let uz = (n - bas) as u16;
    let u = &mut cevap[bas..n];
    u[0..2].copy_from_slice(&sorgu_udp[2..4]);
    u[2..4].copy_from_slice(&sorgu_udp[0..2]);
    u[4..6].copy_from_slice(&uz.to_be_bytes());
    u[6..8].fill(0);
    let mut s = katla(toplam(adres_toplami + 17 + u32::from(uz), u));
    if s == 0 {
        s = 0xffff;
    }
    u[6..8].copy_from_slice(&s.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::tests::{M4, M6, paket4, paket6, saglam};

    const COZUCU4: [u8; 4] = [10, 64, 0, 1];
    const COZUCU6: [u8; 16] = [0xfc, 0, 0xbb, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    fn adlar() -> Adlar {
        let s4 = [100, 64, 0, 1];
        let mut s6 = [0u8; 16];
        s6[15] = 1;
        Adlar::kur(
            [("sunucu.tail1234.ts.net.", Kayit { v4: Some(s4), v6: Some(s6) }), ("mac.tail1234.ts.net", Kayit { v4: Some([100, 64, 0, 5]), v6: None })],
            Some("tail1234.ts.net."),
            &[("ic.ornek.example".into(), "sunucu".into()), ("yok.example".into(), "bilinmeyen".into())],
        )
    }

    fn sorgu(ad: &str, tur: u16) -> Vec<u8> {
        let mut d = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for parca in ad.split('.') {
            d.push(parca.len() as u8);
            d.extend_from_slice(parca.as_bytes());
        }
        d.push(0);
        d.extend_from_slice(&tur.to_be_bytes());
        d.extend_from_slice(&[0, 1]);
        let mut u = vec![0xa0, 0x00, 0, 53, 0, 0, 0, 0];
        u[4..6].copy_from_slice(&((8 + d.len()) as u16).to_be_bytes());
        u.extend_from_slice(&d);
        u
    }

    fn coz(ad: &str, tur: u16, v6: bool) -> Option<Vec<u8>> {
        let p = if v6 { paket6(M6, COZUCU6, 17, &sorgu(ad, tur)) } else { paket4(M4, COZUCU4, 17, &sorgu(ad, tur)) };
        let mut c = [0u8; 600];
        let n = yerel_cevap(&p, &adlar(), &mut c)?;
        Some(c[..n].to_vec())
    }

    fn rcode(c: &[u8]) -> u8 {
        let b = if c[0] >> 4 == 4 { 28 } else { 48 };
        c[b + 3] & 0x0f
    }
    fn cevap_sayisi(c: &[u8]) -> u8 {
        let b = if c[0] >> 4 == 4 { 28 } else { 48 };
        c[b + 7]
    }

    #[test]
    fn a_kaydi() {
        let c = coz("Sunucu.TAIL1234.ts.net", 1, false).unwrap();
        assert!(saglam(&c));
        assert_eq!(c[12..16], COZUCU4);
        assert_eq!(c[16..20], M4);
        assert_eq!(c[20..22], [0, 53]);
        assert_eq!(rcode(&c), 0);
        assert_eq!(cevap_sayisi(&c), 1);
        assert_eq!(c[c.len() - 4..], [100, 64, 0, 1]);
        assert_eq!(c[28..30], [0x12, 0x34]);
    }

    #[test]
    fn aaaa_ve_v6_sorgu() {
        let c = coz("sunucu.tail1234.ts.net", 28, true).unwrap();
        assert!(saglam(&c));
        assert_eq!(c[8..24], COZUCU6);
        assert_eq!(cevap_sayisi(&c), 1);
        assert_eq!(c[c.len() - 1], 1);
        // AAAA yok → NOERROR, cevapsız
        let c = coz("mac.tail1234.ts.net", 28, false).unwrap();
        assert_eq!((rcode(&c), cevap_sayisi(&c)), (0, 0));
        // HTTPS (65) → NOERROR, cevapsız (internete sızmaz)
        let c = coz("sunucu.tail1234.ts.net", 65, false).unwrap();
        assert_eq!((rcode(&c), cevap_sayisi(&c)), (0, 0));
    }

    #[test]
    fn takma_ve_bilinmeyen() {
        let c = coz("fluxer.ic.ornek.example", 1, false).unwrap();
        assert_eq!(c[c.len() - 4..], [100, 64, 0, 1]);
        let c = coz("ic.ornek.example", 1, false).unwrap();
        assert_eq!(cevap_sayisi(&c), 1);
        // tailnet son ekinde bilinmeyen → NXDOMAIN
        let c = coz("yok.tail1234.ts.net", 1, false).unwrap();
        assert_eq!(rcode(&c), 3);
        // hedefi bilinmeyen takma → NXDOMAIN (sızmaz)
        assert_eq!(rcode(&coz("a.yok.example", 1, false).unwrap()), 3);
        // bizim olmayan → yok (Mullvad'a gider)
        assert!(coz("example.com", 1, false).is_none());
        assert!(coz("ornek.example", 1, false).is_none());
        assert!(coz("xic.ornek.example", 1, false).is_none());
    }

    #[test]
    fn bos_tabloda_hic_bakmaz() {
        let p = paket4(M4, COZUCU4, 17, &sorgu("sunucu.tail1234.ts.net", 1));
        assert!(yerel_cevap(&p, &Adlar::default(), &mut [0u8; 600]).is_none());
    }

    #[test]
    fn bozuk_sorgular() {
        let mut u = sorgu("sunucu.tail1234.ts.net", 1);
        u[10] |= 0x80; // QR=1 (cevap)
        let p = paket4(M4, COZUCU4, 17, &u);
        assert!(yerel_cevap(&p, &adlar(), &mut [0u8; 600]).is_none());
        let p = paket4(M4, COZUCU4, 17, &sorgu("sunucu.tail1234.ts.net", 1)[..20]);
        assert!(yerel_cevap(&p, &adlar(), &mut [0u8; 600]).is_none());
        // küçük cevap tamponu
        let p = paket4(M4, COZUCU4, 17, &sorgu("sunucu.tail1234.ts.net", 1));
        assert!(yerel_cevap(&p, &adlar(), &mut [0u8; 40]).is_none());
    }

    proptest::proptest! {
        #[test]
        fn rastgele_panik_yok(b in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..200)) {
            let _ = yerel_cevap(&b, &adlar(), &mut [0u8; 600]);
        }
    }
}
