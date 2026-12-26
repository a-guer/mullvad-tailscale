// ts-motor: Mullvad içinde isteğe bağlı Tailscale. ts-cihaz (Rust) bu süreci tailnet'e ilk pakette başlatır,
// boşta kapatır. Ayrıntı: docs/superpowers/specs/2026-11-28-ts-motor-tasarim.md
//
// Arayüz:
//   - FD 3 (-tun-fd): AF_UNIX SOCK_DGRAM, her datagram bir IP paketi (soket_tun.go).
//   - stdin: ilk satır yapılandırma JSON'u ({"anahtar":"tskey-…"}, isteğe bağlı), sonra komutlar
//     ({"komut":"kapat"}). stdin kapanırsa (ebeveyn öldü) süreç kapanır.
//   - stdout: olaylar, satır başına bir JSON (olay.go).
//   - stderr: günlük (yalnız yerel; günlük gönderimi ts_omit_logtail ile derlenmez).
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"tailscale.com/net/netmon"
	"tailscale.com/tsnet"
)

type yapilandirma struct {
	Anahtar string `json:"anahtar,omitempty"`
}

type komut struct {
	Komut string `json:"komut"`
}

func main() {
	log.SetFlags(log.Lmicroseconds)
	log.SetPrefix("ts-motor: ")
	var (
		dizin    = flag.String("dizin", "", "durum dizini (cihaz anahtarı burada, 0700)")
		ad       = flag.String("ad", "", "tailnet'teki cihaz adı")
		kontrol  = flag.String("kontrol", "", "kontrol sunucusu adresi (boş: Tailscale)")
		arayuzIP = flag.String("arayuz-ip", "", "Tailscale'e bildirilecek tek yerel adres (Mullvad tünel adresi); zorunlu")
		tunFD    = flag.Int("tun-fd", 3, "paket soketinin dosya tanımlayıcısı")
		ayrinti  = flag.Bool("v", false, "Tailscale'in ayrıntılı günlüğü (stderr)")
	)
	flag.Parse()
	if *dizin == "" {
		log.Fatal("-dizin gerekli")
	}
	os.Exit(calis(*dizin, *ad, *kontrol, *arayuzIP, *tunFD, *ayrinti))
}

// arayuzIPCoz: -arayuz-ip zorunlu. Adres yoksa Mullvad tüneli yoktur; süreç çalışsa gerçek yerel adresleri
// Tailscale'e bildirir ve gerçek IP'den çıkardı.
func arayuzIPCoz(s string) (netip.Addr, error) {
	if s == "" {
		return netip.Addr{}, errors.New("-arayuz-ip gerekli (Mullvad tünel adresi)")
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("-arayuz-ip: %w", err)
	}
	if ip.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("-arayuz-ip: %v bir tünel adresi değil", ip)
	}
	return ip, nil
}

func calis(dizin, ad, kontrol, arayuzIP string, tunFD int, ayrinti bool) int {
	ip, err := arayuzIPCoz(arayuzIP)
	if err != nil {
		log.Print(err)
		return 2
	}
	tekArayuz(ip)

	ol := yeniOlaylar(os.Stdout)
	girdi := bufio.NewReader(os.Stdin)

	var yap yapilandirma
	satir, err := girdi.ReadBytes('\n')
	if err != nil && !(errors.Is(err, io.EOF) && len(satir) > 0) {
		log.Printf("yapılandırma okunamadı: %v", err)
		return 1
	}
	if err := json.Unmarshal(satir, &yap); err != nil {
		log.Printf("yapılandırma bozuk: %v", err)
		return 1
	}

	tdev, err := yeniSoketTUN(tunFD)
	if err != nil {
		log.Printf("tun: %v", err)
		return 1
	}

	tsLogf := func(string, ...any) {}
	if ayrinti {
		tsLogf = log.Printf
	}
	if err := os.MkdirAll(dizin, 0o700); err != nil {
		log.Printf("dizin: %v", err)
		return 1
	}
	srv := &tsnet.Server{
		Dir:        dizin,
		Hostname:   ad,
		ControlURL: kontrol,
		AuthKey:    yap.Anahtar,
		Tun:        tdev,
		Port:       sabitPort(dizin),
		Logf:       tsLogf,
		UserLogf:   log.Printf,
	}
	ctx, iptal := context.WithCancel(context.Background())
	defer iptal()

	// Kapanış: "kapat" komutu, stdin'in kapanması ya da SIGTERM/SIGINT.
	go func() {
		for {
			satir, err := girdi.ReadBytes('\n')
			if len(satir) > 0 {
				var k komut
				if json.Unmarshal(satir, &k) == nil && k.Komut == "kapat" {
					iptal()
					return
				}
			}
			if err != nil {
				iptal()
				return
			}
		}
	}()
	sinyal := make(chan os.Signal, 1)
	signal.Notify(sinyal, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		select {
		case <-sinyal:
			iptal()
		case <-ctx.Done():
		}
	}()

	if err := srv.Start(); err != nil {
		ol.hata(fmt.Sprintf("başlatılamadı: %v", err))
		return 1
	}
	kod := izle(ctx, srv, ol)
	srv.Close()
	return kod
}

// tekArayuz: netmon'a tek, sahte bir arayüz verir: Tailscale yerel ağ adreslerini (Wi-Fi'nin 192.168.x'i vb.)
// hiç görmez ve kontrol sunucusuna bildirmez. Android'de netlink yasağını da aşar.
func tekArayuz(ip netip.Addr) {
	bit := 32
	if ip.Is6() {
		bit = 128
	}
	adr := &net.IPNet{IP: ip.AsSlice(), Mask: net.CIDRMask(bit, bit)}
	ifc := &net.Interface{Index: 1, MTU: tunMTU, Name: "mullvad", Flags: net.FlagUp | net.FlagRunning}
	netmon.RegisterInterfaceGetter(func() ([]netmon.Interface, error) {
		return []netmon.Interface{{Interface: ifc, AltAddrs: []net.Addr{adr}}}, nil
	})
}
