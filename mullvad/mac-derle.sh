#!/usr/bin/env bash
# Tailscale'li Mullvad Mac paketi (.pkg, imzasız) — Mac'te tek komut:
#   1. ts-motor (darwin/arm64 + amd64) derlenir (Go gerekir; GOTOOLCHAIN 1.27.5'ü kendisi indirir)
#   2. Mullvad çatalı git'siz ağaca aktarılır (disa-aktar.sh; sürüm adı -dev'siz)
#   3. ağaçta Mullvad'ın build.sh'ı (ts-motor .app/Contents/Resources/mullvad-ts-motor olarak girer)
# Gerekenler: Xcode komut satırı araçları, Rust (rustup), volta (Node), Homebrew bash, protoc, Go.
# Mullvad çatalı: ~/Projeler/mullvadvpn-app, dal ts-motor (2026.7-beta1 + ts-cata-2026.7.diff).
# Kullanım:  mac-derle.sh [çıktı-dizini]   (varsayılan ~/Projeler/ev-derleme/mullvadvpn-app-ts)
#            EVRENSEL=1 mac-derle.sh       (arm64 + x86_64 evrensel paket)
#            HEDEF=aarch64-apple-darwin mac-derle.sh   (makine Intel olsa da yalnız arm64 paket)
set -euo pipefail
[[ $(uname -s) == Darwin ]] || { echo "HATA: yalnız macOS'ta" >&2; exit 1; }
EVAGI=$(cd "$(dirname "$0")/.." && pwd)
CIKTI=${1:-$HOME/Projeler/ev-derleme/mullvadvpn-app-ts}
export MULLVAD=${MULLVAD:-$HOME/Projeler/mullvadvpn-app}
export DAL=${DAL:-ts-motor}
export MASAUSTU_SURUM=${MASAUSTU_SURUM:-2026.7-beta1}

"$EVAGI/go/ts-motor/derle.sh" darwin/arm64 darwin/amd64
[[ ! -e $CIKTI ]] || { echo "HATA: $CIKTI zaten var (sil ya da başka dizin ver)" >&2; exit 1; }
"$EVAGI/mullvad/disa-aktar.sh" "$CIKTI"

cd "$CIKTI"
ARGS=(--optimize)
if [[ -n ${EVRENSEL:-} ]]; then
	ARGS+=(--universal)
	rustup target add aarch64-apple-darwin x86_64-apple-darwin # ağacın kendi Rust sürümüne (rust-toolchain.toml)
fi
# HEDEF=aarch64-apple-darwin: makinenin mimarisinden başka tek hedef (ör. Intel makinede yalnız arm64 paket).
if [[ -n ${HEDEF:-} ]]; then
	rustup target add "$HEDEF"
	export TARGETS=$HEDEF
fi
./build.sh "${ARGS[@]}"
ls -la dist/*.pkg
echo "Kurulum: sudo installer -pkg $(ls dist/*.pkg | head -1) -target /"
