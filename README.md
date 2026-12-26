# Mullvad + Tailscale (derleme deposu)

[Mullvad VPN uygulamasının](https://github.com/mullvad/mullvadvpn-app) içine isteğe bağlı Tailscale ekleyen yama ve
macOS paketini üreten iş akışı. Kişisel kullanım içindir; Mullvad VPN AB ve Tailscale Inc. ile ilgisi yoktur, ikisi
de bu paketi desteklemez. Paketler Apple imzalı değildir.

- `mullvad/ts-cata.diff`: `android/2026.14` etiketinin üstüne yama
- `crates/ts-cihaz`: tünel sargısı ve Tailscale sürecinin yaşam döngüsü (Rust)
- `go/ts-motor`: gömülü Tailscale (Go, `tailscale.com` kitaplığı)

Tailscale trafiği yalnız Mullvad tüneli açıkken ve onun içinden gider. Lisans: GPL-3.0 (`LICENSE.md`), Mullvad'ınki.
