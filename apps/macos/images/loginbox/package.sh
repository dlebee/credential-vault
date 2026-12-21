#!/bin/sh
# Turns out/ into the release assets of loginbox/v<VERSION>:
#   Image, initramfs.gz            as built
#   loginbox.SHA256SUMS            out/SHA256SUMS: what the app installs
#   disk.img.zst.00, .01, ...      disk.img, zstd -19, in parts of 200 MiB
#                                  (GitHub assets are capped at 256 MiB here)
#   SHA256SUMS                     every asset above, nothing else
# The same out/ gives the same bytes. Usage: ./package.sh <dest>
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUT="$HERE/out"
DEST=${1:?usage: package.sh <dest>}
command -v zstd >/dev/null || { echo "zstd not found" >&2; exit 1; }
(cd "$OUT" && shasum -a 256 -c SHA256SUMS >/dev/null)
rm -rf "$DEST" && mkdir -p "$DEST"
cp "$OUT/Image" "$OUT/initramfs.gz" "$DEST/"
cp "$OUT/SHA256SUMS" "$DEST/loginbox.SHA256SUMS"
zstd -q -19 -T1 --no-progress -o "$DEST/disk.img.zst" "$OUT/disk.img"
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
