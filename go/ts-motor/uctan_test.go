//go:build uctan

// Uçtan uca deneme: iki ts-motor süreci, gerçek bir kontrol sunucusu (headscale) üzerinden.
// Çalıştırma: go/ts-motor/uctan.sh (headscale'i kurar, anahtar üretir, bu testi koşar).
//
//	TS_MOTOR    ts-motor ikilisi
//	TS_KONTROL  kontrol sunucusu adresi
//	TS_ANAHTAR  yeniden kullanılabilir ön yetki anahtarı
//	TS_ARAYUZ   -arayuz-ip
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type dugum struct {
	t      *testing.T
	ad     string
	cmd    *exec.Cmd
	fd     int // ebeveyn ucu (bloklayan)
	stdin  *os.File
	olay   chan olay
	ip4    netip.Addr
	ip6    netip.Addr
	basla  time.Time
	hazirS time.Duration
}

func ortam(t *testing.T, ad string) string {
	v := os.Getenv(ad)
	if v == "" {
		t.Skipf("%s yok (uctan.sh ile çalıştır)", ad)
	}
	return v
}

func dugumBaslat(t *testing.T, ad, dizin string) *dugum {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	unix.CloseOnExec(fds[0]) // SOCK_CLOEXEC macOS'ta yok
	unix.CloseOnExec(fds[1])
	for _, opt := range []int{unix.SO_SNDBUF, unix.SO_RCVBUF} {
		unix.SetsockoptInt(fds[0], unix.SOL_SOCKET, opt, 4<<20)
	}
	cocuk := os.NewFile(uintptr(fds[1]), "tun")
	args := []string{"-dizin", dizin, "-ad", ad, "-kontrol", ortam(t, "TS_KONTROL"), "-arayuz-ip", ortam(t, "TS_ARAYUZ")}
	if os.Getenv("TS_AYRINTI") != "" {
		args = append(args, "-v")
	}
	cmd := exec.Command(ortam(t, "TS_MOTOR"), args...)
	cmd.ExtraFiles = []*os.File{cocuk} // FD 3
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), "TS_DEBUG_USE_DERP_HTTP=1") // test DERP'i düz HTTP
	pr, pw, _ := os.Pipe()
	cmd.Stdin = pr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	d := &dugum{t: t, ad: ad, cmd: cmd, fd: fds[0], stdin: pw, olay: make(chan olay, 16)}
	d.basla = time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pr.Close()
	cocuk.Close()
	yap, _ := json.Marshal(yapilandirma{Anahtar: os.Getenv("TS_ANAHTAR")})
	pw.Write(append(yap, '\n'))
	go func() {
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var o olay
			if json.Unmarshal(sc.Bytes(), &o) == nil {
				d.olay <- o
			}
		}
		close(d.olay)
	}()
	return d
}

func (d *dugum) hazirBekle(sure time.Duration) olay {
	d.t.Helper()
	zaman := time.After(sure)
	for {
		select {
		case o, ok := <-d.olay:
			if !ok {
				d.t.Fatalf("%s: süreç bitti", d.ad)
			}
			switch o.Olay {
			case "hazir":
				d.hazirS = time.Since(d.basla)
				d.ip4 = netip.MustParseAddr(o.IP4)
				if o.IP6 != "" {
					d.ip6 = netip.MustParseAddr(o.IP6)
				}
				return o
			case "hata", "giris_gerekli":
				d.t.Logf("%s: %+v", d.ad, o)
			}
		case <-zaman:
			d.t.Fatalf("%s: %v içinde hazır olmadı", d.ad, sure)
		}
	}
}

func (d *dugum) kapat() time.Duration {
	t0 := time.Now()
	d.stdin.Write([]byte(`{"komut":"kapat"}` + "\n"))
	bitti := make(chan struct{})
	go func() { d.cmd.Wait(); close(bitti) }()
	select {
	case <-bitti:
	case <-time.After(5 * time.Second):
		d.cmd.Process.Kill()
		<-bitti
		d.t.Errorf("%s: 5 sn'de kapanmadı, öldürüldü", d.ad)
	}
	unix.Close(d.fd)
	d.stdin.Close()
	return time.Since(t0)
}

// --- paket yardımcıları ---

func toplam(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func ipv4(src, dst netip.Addr, proto byte, yuk []byte) []byte {
	p := make([]byte, 20+len(yuk))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8] = 64
	p[9] = proto
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[10:], toplam(p[:20]))
	copy(p[20:], yuk)
	return p
}

func icmpEcho(src, dst netip.Addr, tur byte, sira uint16, veri []byte) []byte {
	y := make([]byte, 8+len(veri))
	y[0] = tur
	binary.BigEndian.PutUint16(y[4:], 0x7e57)
	binary.BigEndian.PutUint16(y[6:], sira)
	copy(y[8:], veri)
	binary.BigEndian.PutUint16(y[2:], toplam(y))
	return ipv4(src, dst, 1, y)
}

func ipv6(src, dst netip.Addr, nh byte, yuk []byte) []byte {
	p := make([]byte, 40+len(yuk))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(len(yuk)))
	p[6] = nh
	p[7] = 64
	s, d := src.As16(), dst.As16()
	copy(p[8:], s[:])
	copy(p[24:], d[:])
	copy(p[40:], yuk)
	return p
}

// icmp6Echo: ICMPv6 echo (tur 128 istek, 129 cevap); sağlama toplamı sözde başlıkla.
func icmp6Echo(src, dst netip.Addr, tur byte, sira uint16, veri []byte) []byte {
	y := make([]byte, 8+len(veri))
	y[0] = tur
	binary.BigEndian.PutUint16(y[4:], 0x7e57)
	binary.BigEndian.PutUint16(y[6:], sira)
	copy(y[8:], veri)
	s, d := src.As16(), dst.As16()
	sozde := make([]byte, 0, 40+len(y))
	sozde = append(sozde, s[:]...)
	sozde = append(sozde, d[:]...)
	sozde = binary.BigEndian.AppendUint32(sozde, uint32(len(y)))
	sozde = append(sozde, 0, 0, 0, 58)
	sozde = append(sozde, y...)
	binary.BigEndian.PutUint16(y[2:], toplam(sozde))
	return ipv6(src, dst, 58, y)
}

func udp(src, dst netip.Addr, yuk []byte) []byte {
	y := make([]byte, 8+len(yuk))
	binary.BigEndian.PutUint16(y[0:], 40000)
	binary.BigEndian.PutUint16(y[2:], 40001)
	binary.BigEndian.PutUint16(y[4:], uint16(len(y)))
	copy(y[8:], yuk)
	// sağlama toplamı 0 (IPv4'te isteğe bağlı)
	return ipv4(src, dst, 17, y)
}

// yankici: düğümün ebeveyn ucunda ICMP echo isteklerine cevap verir, UDP'leri sayar.
func yankici(d *dugum, udpSay *int64, dur <-chan struct{}) {
	buf := make([]byte, 65536)
	for {
		select {
		case <-dur:
			return
		default:
		}
		unix.SetsockoptTimeval(d.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100000})
		n, err := unix.Read(d.fd, buf)
		if err != nil || n < 28 {
			continue
		}
		p := buf[:n]
		if p[0]>>4 == 6 {
			if n >= 48 && p[6] == 58 && p[40] == 128 {
				src := netip.AddrFrom16([16]byte(p[8:24]))
				dst := netip.AddrFrom16([16]byte(p[24:40]))
				unix.Write(d.fd, icmp6Echo(dst, src, 129, binary.BigEndian.Uint16(p[46:]), p[48:]))
			}
			continue
		}
		switch p[9] {
		case 1:
			if p[20] != 8 {
				continue
			}
			src := netip.AddrFrom4([4]byte(p[12:16]))
			dst := netip.AddrFrom4([4]byte(p[16:20]))
			cevap := icmpEcho(dst, src, 0, binary.BigEndian.Uint16(p[26:]), p[28:])
			unix.Write(d.fd, cevap)
		case 17:
			*udpSay++
		}
	}
}

// ping: a'dan b'ye echo; cevabı a'nın ucunda bekler.
func ping(a *dugum, hedef netip.Addr, sira uint16, sure time.Duration) (time.Duration, bool) {
	veri := []byte("ts-motor-deneme-0123456789abcdef")
	t0 := time.Now()
	unix.Write(a.fd, icmpEcho(a.ip4, hedef, 8, sira, veri))
	buf := make([]byte, 2048)
	son := t0.Add(sure)
	for time.Now().Before(son) {
		unix.SetsockoptTimeval(a.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 50000})
		n, err := unix.Read(a.fd, buf)
		if err != nil || n < 28 {
			continue
		}
		if buf[9] == 1 && buf[20] == 0 && binary.BigEndian.Uint16(buf[26:]) == sira {
			return time.Since(t0), true
		}
	}
	return 0, false
}

// ping6: a'dan b'ye ICMPv6 echo; cevabı a'nın ucunda bekler.
func ping6(a *dugum, hedef netip.Addr, sira uint16, sure time.Duration) (time.Duration, bool) {
	veri := []byte("ts-motor-deneme-0123456789abcdef")
	t0 := time.Now()
	unix.Write(a.fd, icmp6Echo(a.ip6, hedef, 128, sira, veri))
	buf := make([]byte, 2048)
	son := t0.Add(sure)
	for time.Now().Before(son) {
		unix.SetsockoptTimeval(a.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 50000})
		n, err := unix.Read(a.fd, buf)
		if err != nil || n < 48 {
			continue
		}
		if buf[0]>>4 == 6 && buf[6] == 58 && buf[40] == 129 && binary.BigEndian.Uint16(buf[46:]) == sira {
			return time.Since(t0), true
		}
	}
	return 0, false
}

func ilkCevap(a *dugum, hedef netip.Addr, sure time.Duration) (time.Duration, bool) {
	son := time.Now().Add(sure)
	for i := uint16(1); time.Now().Before(son); i++ {
		if _, ok := ping(a, hedef, 1000+i, 250*time.Millisecond); ok {
			return time.Since(a.basla), true
		}
	}
	return 0, false
}

// bagSay: sürecin tüm iş parçacıklarının bağlam geçişleri (her uyanma en az bir gönüllü geçiş).
func bagSay(pid int) (gonullu, zorunlu int64) {
	gor, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/status", pid))
	for _, g := range gor {
		b, _ := os.ReadFile(g)
		for _, s := range strings.Split(string(b), "\n") {
			f := strings.Fields(s)
			if len(f) == 2 && f[0] == "voluntary_ctxt_switches:" {
				v, _ := strconv.ParseInt(f[1], 10, 64)
				gonullu += v
			}
			if len(f) == 2 && f[0] == "nonvoluntary_ctxt_switches:" {
				v, _ := strconv.ParseInt(f[1], 10, 64)
				zorunlu += v
			}
		}
	}
	return
}

func TestUctanUca(t *testing.T) {
	ortam(t, "TS_MOTOR")
	kok := t.TempDir()

	sunucu := dugumBaslat(t, "sunucu", filepath.Join(kok, "sunucu"))
	defer sunucu.kapat()
	sunucu.hazirBekle(60 * time.Second)
	t.Logf("sunucu hazır: %v (%v, ilk giriş)", sunucu.ip4, sunucu.hazirS.Round(time.Millisecond))
	var udpSay int64
	dur := make(chan struct{})
	defer close(dur)
	go yankici(sunucu, &udpSay, dur)

	tel := dugumBaslat(t, "telefon", filepath.Join(kok, "telefon"))
	o := tel.hazirBekle(60 * time.Second)
	t.Logf("telefon hazır: %v (%v, ilk giriş), eşler: %+v", tel.ip4, tel.hazirS.Round(time.Millisecond), o.Esler)

	ilk, ok := ilkCevap(tel, sunucu.ip4, 30*time.Second)
	if !ok {
		t.Fatal("ilk giriş: sunucudan cevap yok")
	}
	t.Logf("ilk giriş: başlatmadan ilk cevaba %v", ilk.Round(time.Millisecond))

	// Gecikme (bağlantı oturduktan sonra).
	time.Sleep(2 * time.Second)
	var rtt []time.Duration
	for i := range 200 {
		if d, ok := ping(tel, sunucu.ip4, uint16(i), time.Second); ok {
			rtt = append(rtt, d)
		}
	}
	sort.Slice(rtt, func(i, j int) bool { return rtt[i] < rtt[j] })
	if len(rtt) < 190 {
		t.Fatalf("200 ping'den %d cevap", len(rtt))
	}
	t.Logf("gecikme (200 ping, %d cevap): p50 %v, p99 %v", len(rtt), rtt[len(rtt)/2], rtt[len(rtt)*99/100])

	// Hız: 1200 baytlık UDP, 3 sn, geri basınçlı (bloklayan yazma).
	yuk := make([]byte, 1200-28)
	pk := udp(tel.ip4, sunucu.ip4, yuk)
	udpSay = 0
	var gonderilen int64
	t0 := time.Now()
	for time.Since(t0) < 3*time.Second {
		if _, err := unix.Write(tel.fd, pk); err == nil {
			gonderilen++
		}
	}
	gecen := time.Since(t0)
	time.Sleep(500 * time.Millisecond)
	alinan := udpSay
	t.Logf("hız: %d gönderildi, %d alındı (%.1f%% kayıp), %.0f Mbit/sn alınan, %.0f paket/sn",
		gonderilen, alinan, 100*float64(gonderilen-alinan)/float64(gonderilen),
		float64(alinan)*1200*8/gecen.Seconds()/1e6, float64(alinan)/gecen.Seconds())

	// Boşta uyanma: 30 sn hiç trafik yok.
	g0, z0 := bagSay(tel.cmd.Process.Pid)
	time.Sleep(30 * time.Second)
	g1, z1 := bagSay(tel.cmd.Process.Pid)
	t.Logf("boşta 30 sn (süreç açıkken): %d gönüllü + %d zorunlu bağlam geçişi (≈%.1f/sn)",
		g1-g0, z1-z0, float64(g1-g0+z1-z0)/30)

	// İsteğe bağlı: kapat, yeniden aç (cihaz anahtarı diskte), ilk cevaba kadar geçen süre.
	kapanis := tel.kapat()
	t.Logf("kapanış: %v", kapanis.Round(time.Millisecond))
	// 1 sn: çökme sonrası hızlı açılış; 10 sn: eşin eski uç noktaya güveni (~6,5 sn) düşmüş, gerçek
	// kullanımdaki gibi (motor 60 sn boşta kalınca kapanır).
	for i, ara := range []time.Duration{time.Second, time.Second, 10 * time.Second, 10 * time.Second} {
		time.Sleep(ara)
		tel = dugumBaslat(t, "telefon", filepath.Join(kok, "telefon"))
		tel.hazirBekle(30 * time.Second)
		ilk, ok := ilkCevap(tel, sunucu.ip4, 30*time.Second)
		if !ok {
			t.Fatalf("yeniden açılış %d: cevap yok", i+1)
		}
		t.Logf("yeniden açılış %d (%v sonra): hazır %v, ilk cevap %v", i+1, ara, tel.hazirS.Round(time.Millisecond), ilk.Round(time.Millisecond))
		tel.kapat()
	}
}

// IPv6: tailnet'in fd7a:115c:a1e0::/48 adresleri de taşınmalı (MagicDNS önce AAAA verir).
func TestUctanUcaIPv6(t *testing.T) {
	ortam(t, "TS_MOTOR")
	kok := t.TempDir()
	sunucu := dugumBaslat(t, "sunucu6", filepath.Join(kok, "sunucu"))
	defer sunucu.kapat()
	sunucu.hazirBekle(60 * time.Second)
	dur := make(chan struct{})
	defer close(dur)
	var udpSay int64
	go yankici(sunucu, &udpSay, dur)
	tel := dugumBaslat(t, "telefon6", filepath.Join(kok, "telefon"))
	defer tel.kapat()
	tel.hazirBekle(60 * time.Second)
	if !tel.ip6.IsValid() || !sunucu.ip6.IsValid() {
		t.Fatalf("hazır olayında IPv6 yok: telefon %v, sunucu %v", tel.ip6, sunucu.ip6)
	}
	t.Logf("telefon %v / %v, sunucu %v / %v", tel.ip4, tel.ip6, sunucu.ip4, sunucu.ip6)
	if _, ok := ilkCevap(tel, sunucu.ip4, 30*time.Second); !ok {
		t.Fatal("IPv4: cevap yok")
	}
	cevap := 0
	for i := range 20 {
		if _, ok := ping6(tel, sunucu.ip6, uint16(i), time.Second); ok {
			cevap++
		}
	}
	if cevap < 18 {
		t.Fatalf("IPv6: 20 ping'den %d cevap", cevap)
	}
	t.Logf("IPv6: 20 ping'den %d cevap", cevap)
}
