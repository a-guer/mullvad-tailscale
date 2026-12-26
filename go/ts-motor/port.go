package main

import (
	"crypto/rand"
	"encoding/binary"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// sabitPort: motorun UDP portu açılışlar arasında aynı kalır (dizinde "port" dosyası; ilk açılışta rastgele).
// Eşler cihazı kısa süre eski uç noktasında (ip:port) güvenilir sayar; port değişirse yeniden açılıştan
// sonraki ilk el sıkışma cevabı o eski porta gidip kaybolur ve WireGuard 5 sn sonra yeniden dener.
// Port kullanımdaysa 0 (rastgele) döner; Tailscale yine çalışır.
func sabitPort(dizin string) uint16 {
	yol := filepath.Join(dizin, "port")
	if b, err := os.ReadFile(yol); err == nil {
		if p, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 16); err == nil && p >= 1024 {
			return uint16(p)
		}
	}
	var r [2]byte
	rand.Read(r[:])
	p := 20000 + binary.BigEndian.Uint16(r[:])%40000 // 20000-59999
	if err := os.WriteFile(yol, []byte(strconv.Itoa(int(p))+"\n"), 0o600); err != nil {
		log.Printf("port kaydedilemedi: %v", err)
	}
	return p
}
