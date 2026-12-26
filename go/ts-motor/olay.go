package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"sort"
	"strings"
	"sync"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

// Olaylar stdout'a satır başına bir JSON nesnesi olarak yazılır. Alanlar ts-cihaz'daki karşılıklarıyla aynı.
type olay struct {
	Olay  string `json:"olay"`
	Ileti string `json:"ileti,omitempty"`
	URL   string `json:"url,omitempty"`
	IP4   string `json:"ip4,omitempty"`
	IP6   string `json:"ip6,omitempty"`
	DNS   string `json:"dns,omitempty"`
	Sonek string `json:"sonek,omitempty"`
	Esler []es   `json:"esler,omitempty"`
}

type es struct {
	Ad        string `json:"ad"`
	DNS       string `json:"dns,omitempty"`
	IP4       string `json:"ip4,omitempty"`
	IP6       string `json:"ip6,omitempty"`
	Cevrimici bool   `json:"cevrimici"`
}

type olaylar struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func yeniOlaylar(w io.Writer) *olaylar { return &olaylar{enc: json.NewEncoder(w)} }

func (o *olaylar) yaz(v olay) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.enc.Encode(v); err != nil {
		log.Printf("olay yazılamadı: %v", err)
	}
}

func (o *olaylar) hata(ileti string) { o.yaz(olay{Olay: "hata", Ileti: ileti}) }

// durumOlayi: "hazir" ya da "esler" olayını Tailscale durumundan kurar.
func durumOlayi(tur string, st *ipnstate.Status) olay {
	v := olay{Olay: tur}
	for _, ip := range st.TailscaleIPs {
		if ip.Is4() && v.IP4 == "" {
			v.IP4 = ip.String()
		} else if ip.Is6() && v.IP6 == "" {
			v.IP6 = ip.String()
		}
	}
	if st.Self != nil {
		v.DNS = strings.TrimSuffix(st.Self.DNSName, ".")
	}
	if st.CurrentTailnet != nil {
		v.Sonek = st.CurrentTailnet.MagicDNSSuffix
	}
	for _, p := range st.Peer {
		e := es{Ad: p.HostName, DNS: strings.TrimSuffix(p.DNSName, "."), Cevrimici: p.Online}
		for _, ip := range p.TailscaleIPs {
			if ip.Is4() && e.IP4 == "" {
				e.IP4 = ip.String()
			} else if ip.Is6() && e.IP6 == "" {
				e.IP6 = ip.String()
			}
		}
		v.Esler = append(v.Esler, e)
	}
	sort.Slice(v.Esler, func(i, j int) bool { return v.Esler[i].DNS < v.Esler[j].DNS })
	return v
}

// izle: Tailscale'in durum akışını olaylara çevirir; ctx bitince 0 döner.
func izle(ctx context.Context, srv *tsnet.Server, ol *olaylar) int {
	lc, err := srv.LocalClient()
	if err != nil {
		ol.hata(err.Error())
		return 1
	}
	w, err := lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil {
		if ctx.Err() != nil {
			return 0
		}
		ol.hata(err.Error())
		return 1
	}
	defer w.Close()

	hazir, girisBildirildi := false, false
	durum := func(tur string) {
		st, err := lc.Status(ctx)
		if err != nil {
			if ctx.Err() == nil {
				ol.hata(err.Error())
			}
			return
		}
		ol.yaz(durumOlayi(tur, st))
	}
	for {
		n, err := w.Next()
		if err != nil {
			if ctx.Err() != nil {
				return 0
			}
			ol.hata(err.Error())
			return 1
		}
		if n.ErrMessage != nil {
			ol.hata(*n.ErrMessage)
		}
		if n.BrowseToURL != nil && *n.BrowseToURL != "" {
			ol.yaz(olay{Olay: "giris_gerekli", URL: *n.BrowseToURL})
			girisBildirildi = true
		}
		if n.State != nil {
			switch *n.State {
			// Starting'de değil Running'de: Starting'de ev DERP'i henüz yok, ilk el sıkışma doğrudan yoldan
			// gidip (eş yeni portu tanımıyor) kaybolabiliyor → WireGuard 5 sn sonra yeniden dener. Running
			// netcheck'ten (gerçek DERP haritasıyla birkaç yüz ms) hemen sonra gelir.
			case ipn.Running:
				if !hazir {
					hazir = true
					durum("hazir")
				}
			case ipn.NeedsLogin:
				hazir = false
				if !girisBildirildi && srv.AuthKey == "" {
					ol.yaz(olay{Olay: "giris_gerekli"})
					girisBildirildi = true
				}
			case ipn.NeedsMachineAuth:
				ol.yaz(olay{Olay: "onay_bekleniyor"})
			}
		}
		if hazir && (len(n.PeersChanged) > 0 || len(n.PeersRemoved) > 0) {
			durum("esler")
		}
	}
}
