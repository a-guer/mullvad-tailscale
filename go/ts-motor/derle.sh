#!/usr/bin/env bash
# ts-motor'u derler: statik (CGO_ENABLED=0), gereksiz Tailscale özellikleri derlenmeden.
#   ./derle.sh                 → dist/ts-motor-<os>-<arch> (android/arm64, darwin/arm64, darwin/amd64, linux/amd64, linux/arm64)
#   ./derle.sh android/arm64   → yalnız o hedef
#   ./derle.sh --etiketler     → yalnız derleme etiketlerini basar
set -euo pipefail
cd "$(dirname "$0")"
export GOTOOLCHAIN=go1.27.5

# Tutulan özellikler. Geri kalan her şey ts_omit_* ile dışarıda; özellikle:
#   logtail (log.tailscale.io'ya günlük), c2n/debug (kontrolün cihazdan hata ayıklama bilgisi istemesi),
#   posture (cihaz duruşu, seri no), portlist (açık portların bildirimi), clientupdate, captiveportal,
#   portmapper (UPnP/NAT-PMP: Mullvad arkasında anlamsız), ssh, taildrop, drive, serve, webclient, useproxy.
TUT="cli netstack nattraversal udptransport tailnetlock androidbin androiddns dns ipnbus"

etiketler() {
	local f mod
	go mod download tailscale.com # indirilmemişse .Dir boş gelir, etiketsiz (günlük gönderen) ikili çıkardı
	mod=$(go list -m -f '{{.Dir}}' tailscale.com)
	[ -f "$mod/feature/featuretags/featuretags.go" ] || { echo "tailscale.com kaynağı yok" >&2; return 1; }
	local et=""
	for f in $(grep -oE '^\s+"[a-z0-9]+": +\{' "$mod/feature/featuretags/featuretags.go" | tr -d ' "{:\t'); do
		case " $TUT " in *" $f "*) ;; *) et="$et,ts_omit_$f" ;; esac
	done
	echo "${et#,}"
}

if [ "${1:-}" = "--etiketler" ]; then
	etiketler
	exit 0
fi

ET=$(etiketler)
HEDEFLER=("${@:-android/arm64 darwin/arm64 darwin/amd64 linux/amd64 linux/arm64}")
mkdir -p dist
for h in ${HEDEFLER[@]}; do
	os=${h%/*} arch=${h#*/}
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -tags "$ET" -trimpath -ldflags='-s -w -buildid=' \
		-o "dist/ts-motor-$os-$arch" .
	printf '%-28s %s\n' "dist/ts-motor-$os-$arch" "$(du -h "dist/ts-motor-$os-$arch" | cut -f1)"
done
