package main

import (
	"bytes"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
)

func ciftKur(t *testing.T) (*soketTUN, int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	unix.CloseOnExec(fds[0]) // SOCK_CLOEXEC macOS'ta yok
	unix.CloseOnExec(fds[1])
	st, err := yeniSoketTUN(fds[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close(); unix.Close(fds[1]) })
	return st, fds[1]
}

func paket(i, n int) []byte {
	p := make([]byte, n)
	for j := range p {
		p[j] = byte(i + j)
	}
	return p
}

// Kuyrukta bekleyen paketler tek Read'de, aralık kuralına uyarak gelir.
func TestTopluOkuma(t *testing.T) {
	st, karsi := ciftKur(t)
	var gonderilen [][]byte
	for i := range 10 {
		p := paket(i, 60+i*100)
		gonderilen = append(gonderilen, p)
		if _, err := unix.Write(karsi, p); err != nil {
			t.Fatal(err)
		}
	}
	slab := make([]byte, tunToplu*(tunMTU+tun.ReadPacketSpacing)+tun.ReadPacketSpacing)
	pk := make([]tun.ReadPacket, tunToplu)
	n, err := st.Read(slab, pk)
	if err != nil {
		t.Fatal(err)
	}
	if n != 10 {
		t.Fatalf("n = %d, 10 bekleniyordu", n)
	}
	onceki := 0
	for i := range n {
		if pk[i].Offset-onceki < tun.ReadPacketSpacing {
			t.Fatalf("paket %d: aralık %d < %d", i, pk[i].Offset-onceki, tun.ReadPacketSpacing)
		}
		if !bytes.Equal(slab[pk[i].Offset:pk[i].Offset+pk[i].Size], gonderilen[i]) {
			t.Fatalf("paket %d bozuk", i)
		}
		onceki = pk[i].Offset + pk[i].Size
	}
	if len(slab)-onceki < tun.ReadPacketSpacing {
		t.Fatal("son paketten sonra aralık yok")
	}
}

// Slab küçükse kalan paketler sonraki Read'e kalır, kaybolmaz.
func TestKucukSlab(t *testing.T) {
	st, karsi := ciftKur(t)
	for i := range 3 {
		unix.Write(karsi, paket(i, 1000))
	}
	slab := make([]byte, 2*tun.ReadPacketSpacing+tunMTU+1)
	pk := make([]tun.ReadPacket, tunToplu)
	toplam := 0
	for toplam < 3 {
		n, err := st.Read(slab, pk)
		if err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("n = %d, 1 bekleniyordu", n)
		}
		toplam += n
	}
}

func TestYazma(t *testing.T) {
	st, karsi := ciftKur(t)
	const off = 16
	var bufs [][]byte
	for i := range 5 {
		b := make([]byte, off+200)
		copy(b[off:], paket(i, 200))
		bufs = append(bufs, b)
	}
	n, err := st.Write(bufs, off)
	if err != nil || n != 5 {
		t.Fatalf("Write = %d, %v", n, err)
	}
	al := make([]byte, 2000)
	for i := range 5 {
		m, err := unix.Read(karsi, al)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(al[:m], paket(i, 200)) {
			t.Fatalf("paket %d bozuk", i)
		}
	}
}

// Close, bekleyen Read'i uyandırır.
func TestKapatOkumayiBirakir(t *testing.T) {
	st, _ := ciftKur(t)
	bitti := make(chan error, 1)
	go func() {
		slab := make([]byte, 4096)
		pk := make([]tun.ReadPacket, tunToplu)
		_, err := st.Read(slab, pk)
		bitti <- err
	}()
	time.Sleep(50 * time.Millisecond)
	st.Close()
	select {
	case err := <-bitti:
		if err == nil {
			t.Fatal("hata bekleniyordu")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read uyanmadı")
	}
}
