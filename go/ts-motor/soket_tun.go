package main

// soketTUN: Tailscale motorunun TUN'u. Gerçek bir TUN aygıtı yerine ebeveynden (ts-cihaz) devralınan bir
// AF_UNIX SOCK_DGRAM soketi: her datagram bir IP paketi. Ebeveyn → motor: uygulamaların tailnet'e giden
// paketleri; motor → ebeveyn: tailnet'ten gelenler.
//
// Okuma toplu: ilk paket gelene kadar Go'nun poller'ında beklenir (uyanma yok), sonra MSG_DONTWAIT ile
// kuyrukta ne varsa (BatchSize'a kadar) tek seferde alınır.

import (
	"errors"
	"os"
	"sync"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
)

const (
	tunMTU   = 1280 // Tailscale'in varsayılanı; ts-cihaz TCP MSS'yi buna göre kısar.
	tunToplu = 64
)

type soketTUN struct {
	f  *os.File
	rc interface {
		Read(func(uintptr) bool) error
		Write(func(uintptr) bool) error
	}
	events   chan tun.Event
	kapandi  chan struct{}
	kapatBir sync.Once
}

// yeniSoketTUN: fd'yi devralır (bloklamasız yapılır, Go poller'ına kaydedilir).
func yeniSoketTUN(fd int) (*soketTUN, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	for _, opt := range []int{unix.SO_SNDBUF, unix.SO_RCVBUF} {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, opt, 4<<20) // en iyi çaba; sınır çekirdekte
	}
	f := os.NewFile(uintptr(fd), "ts-tun")
	if f == nil {
		return nil, errors.New("geçersiz tun fd")
	}
	rc, err := f.SyscallConn()
	if err != nil {
		f.Close()
		return nil, err
	}
	t := &soketTUN{f: f, rc: rc, events: make(chan tun.Event, 1), kapandi: make(chan struct{})}
	t.events <- tun.EventUp
	return t, nil
}

func (t *soketTUN) File() *os.File { return nil }

func (t *soketTUN) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	const s = tun.ReadPacketSpacing
	n := 0
	var rerr error
	err := t.rc.Read(func(fd uintptr) bool {
		off := s
		if n > 0 {
			off = packets[n-1].Offset + packets[n-1].Size + s
		}
		for n < len(packets) {
			end := len(slab) - s
			if end-off < tunMTU+1 {
				if n == 0 {
					rerr = tun.ErrTooManySegments
					return true
				}
				break
			}
			m, _, e := unix.Recvfrom(int(fd), slab[off:end], unix.MSG_DONTWAIT)
			if e == unix.EINTR {
				continue
			}
			if e == unix.EAGAIN {
				break
			}
			if e != nil {
				rerr = e
				return true
			}
			if m == 0 {
				continue // boş datagram: yok say
			}
			packets[n] = tun.ReadPacket{Offset: off, Size: m}
			n++
			off += m + s
		}
		return n > 0 // false: okunabilir olana kadar poller'da bekle
	})
	if n > 0 {
		return n, nil
	}
	if rerr != nil {
		return 0, rerr
	}
	if err != nil {
		return 0, os.ErrClosed
	}
	return 0, nil
}

// Write: motor → ebeveyn. Ebeveynin kuyruğu doluysa (EAGAIN) poller'da beklenir (geri basınç).
func (t *soketTUN) Write(bufs [][]byte, offset int) (int, error) {
	i := 0
	var werr error
	err := t.rc.Write(func(fd uintptr) bool {
		for i < len(bufs) {
			_, e := unix.Write(int(fd), bufs[i][offset:])
			switch e {
			case nil:
				i++
			case unix.EINTR:
			case unix.EAGAIN:
				return false
			case unix.EMSGSIZE:
				i++ // ebeveyn tamponundan büyük: düşür
			default:
				werr = e
				return true
			}
		}
		return true
	})
	if werr != nil {
		return i, werr
	}
	if err != nil {
		return i, os.ErrClosed
	}
	return i, nil
}

func (t *soketTUN) MTU() (int, error)        { return tunMTU, nil }
func (t *soketTUN) Name() (string, error)    { return "ts-motor", nil }
func (t *soketTUN) Events() <-chan tun.Event { return t.events }
func (t *soketTUN) BatchSize() int           { return tunToplu }

func (t *soketTUN) Close() error {
	var err error
	t.kapatBir.Do(func() {
		close(t.kapandi)
		err = t.f.Close()
		close(t.events)
	})
	return err
}
