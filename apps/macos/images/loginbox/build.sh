#!/bin/sh
# Builds the throwaway login box for one architecture into out/<arch>/:
#   Image          the kernel, from the locked linux-virt package (on arm64
#                  the raw Image, on amd64 the bzImage)
#   initramfs.gz   mounts the disk read-only under a RAM overlay
#   disk.img       read-only ext4 root: Chromium in the cage kiosk compositor,
#                  the sign-in bar extension, and cvsend (guest/loginbox)
#   SHA256SUMS
#
# Usage: ARCH=arm64|amd64 ./build.sh        (default: arm64)
#        ARCH=... ./build.sh fetch          only download and check packages
#
# Every package comes from packages-<alpine arch>.lock (sha256 repo file)
# and is checked before use; downloads are cached in cache/apk/<arch>/.
# Each package is fetched first from our copy of the locked packages (the
# release loginbox-deps-<locks hash>, files named by their SHA-256; see
# README.md), then from Alpine, which keeps only the newest version of a
# package. DEPS_URL overrides our copy's address; DEPS_URL= skips it.
# Needs mke2fs with -d (e2fsprogs 1.47.1+; set MKE2FS to its path) and Go.
set -eu
HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../../../.." && pwd)
ALPINE=https://dl-cdn.alpinelinux.org/alpine/v3.25/
ARCH=${ARCH:-arm64}
case "$ARCH" in
  arm64|aarch64) GOARCH=arm64 APKARCH=aarch64 ;;
  amd64|x86_64) GOARCH=amd64 APKARCH=x86_64 ;;
  *) echo "ARCH must be arm64 or amd64" >&2; exit 1 ;;
esac
# The kernel: linux-virt 7.3.10, as the vault's (apps/macos/images/build.sh).
KVER=7.3.10
K=$KVER-0-virt
LOCK="$HERE/packages-$APKARCH.lock"
CACHE="$HERE/cache/apk/$APKARCH"
WORK="$HERE/.work/$GOARCH"
OUT="$HERE/out/$GOARCH"
MKE2FS=${MKE2FS:-mke2fs}
DEPS_TAG=loginbox-deps-$(cat "$HERE/packages-aarch64.lock" "$HERE/packages-x86_64.lock" | shasum -a 256 | cut -c1-16)
DEPS_URL=${DEPS_URL-https://github.com/dlebee/credential-vault/releases/download/$DEPS_TAG/}

grep -q " linux-virt-$KVER-r[0-9]*\.apk\$" "$LOCK" || { echo "$LOCK does not pin linux-virt $KVER" >&2; exit 1; }

mkdir -p "$CACHE"
grep -v '^#' "$LOCK" | while read -r sum repo file; do
  dest="$CACHE/$file"
  if [ ! -f "$dest" ]; then
    rm -f "$dest.part"
    if [ -n "$DEPS_URL" ] && curl -fsSL "$DEPS_URL$sum.apk" -o "$dest.part" 2>/dev/null; then
      :
    else
      curl -fsSL "$ALPINE$repo/$APKARCH/$file" -o "$dest.part"
    fi
    mv "$dest.part" "$dest"
  fi
  echo "$sum  $dest" | shasum -a 256 -c - >/dev/null || {
    echo "checksum mismatch: $file" >&2
    rm -f "$dest"
    exit 1
  }
done
[ "${1:-}" = fetch ] && exit 0

command -v "$MKE2FS" >/dev/null || { echo "mke2fs not found: install e2fsprogs or set MKE2FS" >&2; exit 1; }

rm -rf "$WORK" && mkdir -p "$WORK/rootfs" "$OUT"
R="$WORK/rootfs"
grep -v '^#' "$LOCK" | while read -r sum repo file; do
  tar -xzf "$CACHE/$file" -C "$R" 2>/dev/null || true
done
rm -f "$R"/.PKGINFO "$R"/.SIGN.* "$R"/.pre-* "$R"/.post-* "$R"/.trigger
[ -f "$R/boot/vmlinuz-virt" ] || { echo "no kernel in linux-virt" >&2; exit 1; }
if [ "$GOARCH" = arm64 ]; then
  # The package ships an EFI zboot kernel; the box boots the Image in it.
  python3 -I - "$R/boot/vmlinuz-virt" "$WORK/Image" <<'PY'
import gzip, struct, sys
d = open(sys.argv[1], 'rb').read()
assert d[:2] == b'MZ' and d[4:8] == b'zimg', 'not an EFI zboot kernel'
off, size = struct.unpack('<II', d[8:16])
open(sys.argv[2], 'wb').write(gzip.decompress(d[off:off + size]))
PY
else
  cp "$R/boot/vmlinuz-virt" "$WORK/Image"
fi
rm -rf "$R/boot"
install -m 0755 "$HERE/guest/login-init" "$R/sbin/login-init"
mkdir -p "$R/opt/cvbanner"
cp "$HERE"/guest/cvbanner/*.js "$HERE"/guest/cvbanner/manifest.json "$R/opt/cvbanner/"
(cd "$ROOT" && GOOS=linux GOARCH=$GOARCH CGO_ENABLED=0 go build -trimpath -ldflags=-s -o "$R/opt/cvsend" ./guest/loginbox)
mkdir -p "$R/proc" "$R/sys" "$R/dev" "$R/tmp" "$R/run" "$R/root"
printf 'root:x:0:0:root:/root:/bin/sh\n' > "$R/etc/passwd"
printf 'root:x:0:\nvideo:x:27:root\ninput:x:28:root\nseat:x:29:root\n' > "$R/etc/group"

# Reproducible: every file gets the same time, archive entries are sorted
# and root-owned, gzip stores no time, and the disk gets a fixed UUID, hash
# seed and creation time. Two builds on one host give the same bytes; the
# release workflow checks that by building twice.
EPOCH_TOUCH=202601010000.00
EPOCH_SECONDS=1767225600
FS_UUID=6c6f6769-6e62-4f78-8000-000000000001

# initramfs: static busybox and the modules to mount the disk (a module
# the kernel has built in is skipped).
I="$WORK/initramfs"
mkdir -p "$I/bin" "$I/mod" "$I/dev" "$I/proc" "$I/sys" "$I/ro" "$I/rw" "$I/newroot"
cp "$R/bin/busybox.static" "$I/bin/busybox"
for m in kernel/lib/crc/crc16 kernel/fs/mbcache kernel/fs/jbd2/jbd2 kernel/fs/ext4/ext4 kernel/drivers/block/virtio_blk kernel/fs/overlayfs/overlay; do
  if [ -f "$R/lib/modules/$K/$m.ko.gz" ]; then
    gunzip -c "$R/lib/modules/$K/$m.ko.gz" > "$I/mod/$(basename $m).ko"
  elif ! grep -qx "$m.ko" "$R/lib/modules/$K/modules.builtin"; then
    echo "kernel $K has no module $m" >&2
    exit 1
  fi
done
cat > "$I/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t devtmpfs dev /dev
for m in crc16 mbcache jbd2 ext4 virtio_blk overlay; do [ -f /mod/$m.ko ] && /bin/busybox insmod /mod/$m.ko 2>/dev/null; done
i=0; while [ ! -b /dev/vda ] && [ $i -lt 50 ]; do /bin/busybox sleep 0.1; i=$((i+1)); done
/bin/busybox mount -t ext4 -o ro /dev/vda /ro
/bin/busybox mount -t tmpfs -o size=1500m tmpfs /rw
/bin/busybox mkdir -p /rw/upper /rw/work
/bin/busybox mount -t overlay overlay -o lowerdir=/ro,upperdir=/rw/upper,workdir=/rw/work /newroot
/bin/busybox mount --move /dev /newroot/dev
exec /bin/busybox switch_root /newroot /sbin/login-init
INIT
chmod 0755 "$I/init"
find "$I" "$R" -exec touch -h -t "$EPOCH_TOUCH" {} +
(cd "$ROOT" && go run ./apps/macos/images/loginbox/mkinitramfs "$I" "$EPOCH_SECONDS") > "$OUT/initramfs.gz"

SIZE=$(du -sm "$R" | cut -f1)
rm -f "$OUT/disk.img"
SOURCE_DATE_EPOCH=$EPOCH_SECONDS E2FSPROGS_FAKE_TIME=$EPOCH_SECONDS "$MKE2FS" -q -t ext4 -L loginbox -N 80000 -U "$FS_UUID" \
  -E "hash_seed=$FS_UUID,root_owner=0:0" -d "$R" "$OUT/disk.img" $((SIZE + SIZE / 5 + 64))M
cp "$WORK/Image" "$OUT/Image"
(cd "$OUT" && shasum -a 256 Image initramfs.gz disk.img > SHA256SUMS)
rm -rf "$WORK"
ls -la "$OUT"
