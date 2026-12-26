//! ts-motor ile konuşma biçimi (go/ts-motor/main.go, olay.go ile aynı): stdin'e yapılandırma ve komut,
//! stdout'tan olay; satır başına bir JSON.
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize)]
pub struct Yapilandirma<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anahtar: Option<&'a str>,
}

pub const KAPAT: &[u8] = b"{\"komut\":\"kapat\"}\n";

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Es {
    #[serde(default)]
    pub ad: String,
    #[serde(default)]
    pub dns: String,
    #[serde(default)]
    pub ip4: Option<std::net::Ipv4Addr>,
    #[serde(default)]
    pub ip6: Option<std::net::Ipv6Addr>,
    #[serde(default)]
    pub cevrimici: bool,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct Olay {
    pub olay: String,
    #[serde(default)]
    pub ileti: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub ip4: Option<std::net::Ipv4Addr>,
    #[serde(default)]
    pub ip6: Option<std::net::Ipv6Addr>,
    #[serde(default)]
    pub dns: String,
    #[serde(default)]
    pub sonek: String,
    #[serde(default)]
    pub esler: Vec<Es>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hazir_olayi() {
        let o: Olay = serde_json::from_str(
            r#"{"olay":"hazir","ip4":"100.64.0.2","ip6":"fd7a:115c:a1e0::2","dns":"telefon.tail.test","sonek":"tail.test","esler":[{"ad":"sunucu","dns":"sunucu.tail.test","ip4":"100.64.0.1","ip6":"fd7a:115c:a1e0::1","cevrimici":true}]}"#,
        )
        .unwrap();
        assert_eq!(o.olay, "hazir");
        assert_eq!(o.ip4, Some("100.64.0.2".parse().unwrap()));
        assert_eq!(o.esler[0].dns, "sunucu.tail.test");
        let o: Olay = serde_json::from_str(r#"{"olay":"giris_gerekli"}"#).unwrap();
        assert!(o.esler.is_empty() && o.ip4.is_none());
    }

    #[test]
    fn yapilandirma() {
        assert_eq!(serde_json::to_string(&Yapilandirma { anahtar: None }).unwrap(), "{}");
        assert_eq!(serde_json::to_string(&Yapilandirma { anahtar: Some("k") }).unwrap(), r#"{"anahtar":"k"}"#);
    }
}
