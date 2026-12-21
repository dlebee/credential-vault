#!/bin/sh
# Turns out/<arch>/ into its release assets of loginbox/v<VERSION>, each
# named <arch>-<file> (arch: arm64 or amd64):
#   <arch>-Image, <arch>-initramfs.gz      as built
#   <arch>-loginbox.SHA256SUMS             out/<arch>/SHA256SUMS: what the
#                                          app installs
#   <arch>-disk.img.zst.00, .01, ...       disk.img, zstd -19, in parts of
#                                          200 MiB (under the asset cap)
# and rewrites <dest>/SHA256SUMS over every asset in <dest>, so packaging
# both architectures into one folder gives the whole release. The same
# out/<arch>/ gives the same bytes.
# Usage: ARCH=arm64|amd64 ./package.sh <dest>    (default: arm64)
#        ./package.sh --sums <dest>              only rewrite SHA256SUMS
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sums() {
  (cd "$1" && ls | grep -v '^SHA256SUMS$' | LC_ALL=C sort | xargs shasum -a 256 > SHA256SUMS)
}
if [ "${1:-}" = --sums ]; then
  sums "${2:?usage: package.sh --sums <dest>}"
  exit 0
fi
case "${ARCH:-arm64}" in
  arm64|aarch64) A=arm64 ;;
  amd64|x86_64) A=amd64 ;;
  *) echo "ARCH must be arm64 or amd64" >&2; exit 1 ;;
esac
OUT="$HERE/out/$A"
DEST=${1:?usage: package.sh <dest>}
command -v zstd >/dev/null || { echo "zstd not found" >&2; exit 1; }
(cd "$OUT" && shasum -a 256 -c SHA256SUMS >/dev/null)
mkdir -p "$DEST"
rm -f "$DEST/$A"-*
cp "$OUT/Image" "$DEST/$A-Image"
cp "$OUT/initramfs.gz" "$DEST/$A-initramfs.gz"
cp "$OUT/SHA256SUMS" "$DEST/$A-loginbox.SHA256SUMS"
zstd -q -19 -T1 --no-progress -o "$DEST/$A-disk.img.zst" "$OUT/disk.img"
python3 -I - "$DEST/$A-disk.img.zst" <<'PY'
import sys
src = sys.argv[1]
part = 200 * 1024 * 1024
with open(src, "rb") as f:
    i = 0
    while True:
        b = f.read(part)
        if not b:
            break
        with open("%s.%02d" % (src, i), "wb") as o:
            o.write(b)
        i += 1
PY
rm "$DEST/$A-disk.img.zst"
sums "$DEST"
ls -la "$DEST"
