#!/usr/bin/env bash
# Uçtan uca deneme (Linux): yerel headscale (gömülü DERP ile) + iki ts-motor; ping, hız, boştaki uyanma,
# yeniden açılış süresi. headscale yoksa $GOBIN'e kurulur. Çalışma dizini: $ISDIZIN (varsayılan geçici).
set -euo pipefail
cd "$(dirname "$0")"
export GOTOOLCHAIN=go1.27.5
HEADSCALE_SURUM=v0.29.8

IS=${ISDIZIN:-$(mktemp -d)}
mkdir -p "$IS/bin" "$IS/hs/run"
HS="$IS/bin/headscale"
[ -x "$HS" ] || GOTOOLCHAIN=auto GOBIN="$IS/bin" go install "github.com/juanfont/headscale/cmd/headscale@$HEADSCALE_SURUM"

cat >"$IS/hs/config.yaml" <<EOF
server_url: http://127.0.0.1:8080
listen_addr: 127.0.0.1:8080
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
noise:
  private_key_path: $IS/hs/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: "hs"
    region_name: "headscale"
    verify_clients: true
    stun_listen_addr: "127.0.0.1:3478"
    private_key_path: $IS/hs/derp_server_private.key
    automatically_add_embedded_derp_region: true
    ipv4: 127.0.0.1
  urls: []
  paths: [$IS/hs/derp.yaml]
  auto_update_enabled: false
disable_check_updates: true
database:
  type: sqlite
  sqlite:
    path: $IS/hs/db.sqlite
log:
  level: warn
policy:
  mode: file
  path: ""
dns:
  magic_dns: true
  base_domain: tail.test
  override_local_dns: false
  nameservers:
    global: []
unix_socket: run/headscale.sock
unix_socket_permission: "0770"
logtail:
  enabled: false
taildrop:
  enabled: false
EOF

# Gerçek DERP haritası gibi en az 3 bölge (netcheck 3 bölgeden cevap bekler; tek bölgede 3 sn zaman aşımına
# düşer). Hepsi aynı gömülü DERP'e gider.
{
	echo "regions:"
	for r in 901 902; do
		cat <<EOR
  $r:
    regionid: $r
    regioncode: hs$r
    regionname: hs$r
    nodes:
      - name: ${r}a
        regionid: $r
        hostname: 127.0.0.1
        ipv4: 127.0.0.1
        stunport: 3478
        derpport: 8080
EOR
	done
} >"$IS/hs/derp.yaml"

# Unix soket yolu 108 karakteri aşmasın: headscale hs/ içinden, göreli yolla.
cd "$IS/hs"
"$HS" -c config.yaml serve >serve.log 2>&1 &
HSPID=$!
trap 'kill $HSPID 2>/dev/null || true' EXIT
for _ in $(seq 50); do [ -S run/headscale.sock ] && break; sleep 0.1; done
"$HS" -c config.yaml users create deneme >/dev/null 2>&1 || true
ANAHTAR=$("$HS" -c config.yaml preauthkeys create --user 1 --reusable --expiration 1h | tail -1)
cd - >/dev/null

HEDEF=$(go env GOARCH)
./derle.sh "linux/$HEDEF" >/dev/null
ET=$(./derle.sh --etiketler)
TS_MOTOR="$PWD/dist/ts-motor-linux-$HEDEF" TS_KONTROL=http://127.0.0.1:8080 TS_ANAHTAR="$ANAHTAR" \
	TS_ARAYUZ="${TS_ARAYUZ:-$(hostname -I | awk '{print $1}')}" \
	go test -tags "uctan,$ET" -run "${TEST_DESEN:-TestUctanUca}" -count=1 -v -timeout 10m .

[ "${RUST:-1}" = 1 ] || exit 0

# MTU_DENEME=1 (root): Mullvad tünelinde dış paket bölünmesinin benzetimi. Loopback MTU'su 1280'e iner, IP
# parçaları düşer (nft, birleştirmeden önce); yalnız mtu_uctan_uca çalışır, sonra eski hâline döner.
if [ "${MTU_DENEME:-0}" = 1 ]; then
	ESKI_MTU=$(cat /sys/class/net/lo/mtu)
	geri_al() { echo "$ESKI_MTU" >/sys/class/net/lo/mtu; nft delete table ip tsdeneme 2>/dev/null || true; kill $HSPID 2>/dev/null || true; }
	trap geri_al EXIT
	echo 1280 >/sys/class/net/lo/mtu
	nft add table ip tsdeneme
	nft add chain ip tsdeneme on '{ type filter hook prerouting priority -500; }'
	nft add rule ip tsdeneme on iif lo ip frag-off '& 0x3fff != 0' counter drop
	TS_MOTOR="$PWD/dist/ts-motor-linux-$HEDEF" TS_KONTROL=http://127.0.0.1:8080 TS_ANAHTAR="$ANAHTAR" TS_YOL_MTU=1280 \
		cargo test --manifest-path ../../Cargo.toml -p ts-cihaz --features aws-lc-rs --test motor_uctan -- --nocapture mtu_uctan_uca
	nft list table ip tsdeneme | grep counter
	exit 0
fi
# Rust tarafı (ts-cihaz Motor: isteğe bağlı açılma, NAT, ad tablosu) aynı kontrol sunucusuyla.
TS_MOTOR="$PWD/dist/ts-motor-linux-$HEDEF" TS_KONTROL=http://127.0.0.1:8080 TS_ANAHTAR="$ANAHTAR" \
	cargo test --manifest-path ../../Cargo.toml -p ts-cihaz --features aws-lc-rs --test motor_uctan -- --nocapture
