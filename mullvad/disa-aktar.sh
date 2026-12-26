#!/usr/bin/env bash
# Mullvad çatalının `ev-agi` dalını git'siz bir derleme ağacına aktarır (M4/M5 P1). Commit edilmemiş
# değişiklikler de girer (`git stash create`: dal ve ref'ler değişmez; yalnız izlenen dosyalar):
#   - git yok → Mullvad sürüm adı `-dev-<hash>` eksiz (Android'de "desteklenmiyor" uyarısı çıkmaz)
#   - ev-agi çalışma alanı ağacın içine (`ev-agi/`); iki `path` bağımlılığı ona göre (konteyner yalnız ağacı görür)
#   - masaüstü sürüm dosyası MASAUSTU_SURUM (taban kodundan önceki son kararlı masaüstü sürümü)
#   - Linux için `dist-assets/binaries/{x86_64,aarch64}-unknown-linux-gnu/{libmnl,libnftnl}.a`, alt modülün sabitlediği
#     commit'ten git ile alınır (commit özeti git'in kendi doğrulaması)
#   - Tailscale sürümü (DAL=ts-motor): ts-motor kaynağı ve derlenmiş ikilileri (`go/ts-motor/dist/`) de girer
# Kullanım:  [DAL=ts-motor] disa-aktar.sh <çıktı-dizini>
set -euo pipefail
hata() { echo "HATA: $*" >&2; exit 1; }
MULLVAD=${MULLVAD:-$HOME/Projeler/mullvadvpn-app}
EVAGI=$(cd "$(dirname "$0")/.." && pwd)
CIKTI=${1:-}
[[ -n $CIKTI ]] || hata "kullanım: $0 <çıktı-dizini>"
MASAUSTU_SURUM=${MASAUSTU_SURUM:-2026.6}
DAL=${DAL:-ev-agi}

[[ $(git -C "$MULLVAD" branch --show-current) == "$DAL" ]] || hata "Mullvad çatalı $DAL dalında değil"
M_REF=$(git -C "$MULLVAD" stash create); M_REF=${M_REF:-$DAL}
E_REF=$(git -C "$EVAGI" stash create); E_REF=${E_REF:-HEAD}
[[ ! -e $CIKTI ]] || hata "$CIKTI zaten var"

mkdir -p "$CIKTI/ev-agi"
CIKTI=$(cd "$CIKTI" && pwd)
git -C "$MULLVAD" archive --format=tar "$M_REF" | tar -x -C "$CIKTI"
# stash create izlenmeyen dosyaları almaz: henüz git'e eklenmemiş yeni dosyalar (yok sayılanlar hariç) da girsin
YENI=$(git -C "$MULLVAD" ls-files --others --exclude-standard | wc -l | tr -d ' ')
git -C "$MULLVAD" ls-files --others --exclude-standard -z | tar -C "$MULLVAD" --null -T - -cf - | tar -x -C "$CIKTI"
git -C "$EVAGI" archive --format=tar "$E_REF" Cargo.toml Cargo.lock crates go | tar -x -C "$CIKTI/ev-agi"
# ts-motor ikilileri git dışı (dist/): varsa kopyala; yoksa Mullvad'ın build.sh'ı Go ile derler
if [[ -d $EVAGI/go/ts-motor/dist ]]; then
    mkdir -p "$CIKTI/ev-agi/go/ts-motor/dist"
    cp -p "$EVAGI"/go/ts-motor/dist/ts-motor-* "$CIKTI/ev-agi/go/ts-motor/dist/" 2>/dev/null || true
fi

cd "$CIKTI"
for f in talpid-wireguard/Cargo.toml mullvad-daemon/Cargo.toml; do
    perl -pi -e 's#path = "\.\./\.\./ev-agi/crates/(ag-cihaz|ts-cihaz)"#path = "../ev-agi/crates/$1"#' "$f"
    grep -qE 'path = "\.\./ev-agi/crates/(ag|ts)-cihaz"' "$f" || hata "$f: ev-agi yolu değiştirilemedi"
done
printf '%s\n' "$MASAUSTU_SURUM" > dist-assets/desktop-product-version.txt

# Linux: vendored C kitaplıkları (alt modül içeriği git archive'da yok)
ALT=$(git -C "$MULLVAD" ls-tree "$DAL" dist-assets/binaries | awk '{print $3}')
[[ $ALT =~ ^[0-9a-f]{40}$ ]] || hata "dist-assets/binaries alt modül commit'i bulunamadı"
HEDEFLER=(x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu)
GECICI=$(mktemp -d)
git -C "$GECICI" init -q
git -C "$GECICI" remote add origin https://github.com/mullvad/mullvadvpn-app-binaries
git -C "$GECICI" sparse-checkout set --no-cone "${HEDEFLER[@]/#/\/}" >/dev/null
git -C "$GECICI" fetch -q --depth 1 --filter=blob:none origin "$ALT"
git -C "$GECICI" checkout -q FETCH_HEAD
[[ $(git -C "$GECICI" rev-parse HEAD) == "$ALT" ]] || hata "alt modül commit'i tutmuyor"
for HEDEF in "${HEDEFLER[@]}"; do
    mkdir -p "dist-assets/binaries/$HEDEF"
    for ad in libmnl.a libnftnl.a; do
        [[ -f $GECICI/$HEDEF/$ad ]] || hata "$HEDEF/$ad alt modülde yok"
        cp "$GECICI/$HEDEF/$ad" "dist-assets/binaries/$HEDEF/$ad"
    done
done
rm -rf "$GECICI"

echo "==> $CIKTI"
echo "    Mullvad $DAL $(git -C "$MULLVAD" rev-parse --short "$DAL")$([[ $M_REF != "$DAL" ]] && echo ' + commit edilmemiş'), ev-agi $(git -C "$EVAGI" rev-parse --short HEAD)$([[ $E_REF != HEAD ]] && echo ' + commit edilmemiş')"
echo "    git'e eklenmemiş yeni dosya: $YENI"
echo "    masaüstü sürümü $MASAUSTU_SURUM, Android $(cat dist-assets/android-version-name.txt)"
echo "    Linux kitaplıkları doğrulandı ($ALT)"
