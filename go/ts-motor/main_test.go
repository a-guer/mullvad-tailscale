package main

import "testing"

// ts-motor yalnız Mullvad tünelinin adresiyle çalışır: adressiz başlarsa işletim sisteminin arayüzlerini (gerçek
// yerel adresler) Tailscale'e bildirir ve tünel olmadan internete çıkar.
func TestArayuzIPZorunlu(t *testing.T) {
	for _, s := range []string{"", "yok", "0.0.0.0", "::"} {
		if ip, err := arayuzIPCoz(s); err == nil {
			t.Errorf("%q kabul edildi: %v", s, ip)
		}
	}
	for _, s := range []string{"10.64.0.7", "fc00:bbbb:bbbb:bb01::7"} {
		if ip, err := arayuzIPCoz(s); err != nil || ip.String() != s {
			t.Errorf("%q: %v, %v", s, ip, err)
		}
	}
}

func TestArayuzIPsizBaslamaz(t *testing.T) {
	if kod := calis(t.TempDir(), "", "", "", -1, false); kod != 2 {
		t.Errorf("çıkış kodu %d, beklenen 2 (adressiz başlatma reddi)", kod)
	}
}
