#!/bin/sh
# Turns out/<arch>/ into the assets of that architecture's release:
# loginbox/v<VERSION> for arm64 (what the app downloads),
# loginbox-amd64/v<VERSION> for amd64. Both have the same layout:
#   Image, initramfs.gz            as built
#   loginbox.SHA256SUMS            out/<arch>/SHA256SUMS: what the app installs
#   disk.img.zst.00, .01, ...      disk.img, zstd -19, in parts of 200 MiB
#                                  (GitHub assets are capped at 256 MiB here)
#   SHA256SUMS                     every asset above, nothing else
# The same out/<arch>/ gives the same bytes.
# Usage: ARCH=arm64|amd64 ./package.sh <dest>    (default: arm64)
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case "${ARCH:-arm64}" in
  arm64|aarch64) A=arm64 ;;
  amd64|x86_64) A=amd64 ;;
  *) echo "ARCH must be arm64 or amd64" >&2; exit 1 ;;
esac
OUT="$HERE/out/$A"
DEST=${1:?usage: package.sh <dest>}
command -v zstd >/dev/null || { echo "zstd not found" >&2; exit 1; }
(cd "$OUT" && shasum -a 256 -c SHA256SUMS >/dev/null)
rm -rf "$DEST" && mkdir -p "$DEST"
cp "$OUT/Image" "$OUT/initramfs.gz" "$DEST/"
cp "$OUT/SHA256SUMS" "$DEST/loginbox.SHA256SUMS"
# The output does not depend on the number of threads.
zstd -q -19 -T0 --no-progress -o "$DEST/disk.img.zst" "$OUT/disk.img"
python3 -I - "$DEST/disk.img.zst" <<'PY'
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
rm "$DEST/disk.img.zst"
(cd "$DEST" && ls | grep -v '^SHA256SUMS$' | LC_ALL=C sort | xargs shasum -a 256 > SHA256SUMS)
ls -la "$DEST"
