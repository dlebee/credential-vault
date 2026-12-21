#!/bin/sh
# Builds the throwaway login box into out/:
#   Image          the vault kernel (../out/arm64/Image, build that first)
#   initramfs.gz   mounts the disk read-only under a RAM overlay
#   disk.img       read-only ext4 root: Chromium in the cage kiosk compositor,
#                  the sign-in bar extension, and cvsend (guest/loginbox)
#   SHA256SUMS
#
# Every package comes from packages.lock (sha256 repo file) and is checked
# before use; downloads are cached in cache/. Needs mke2fs with -d
# (e2fsprogs 1.43+; set MKE2FS to its path) and Go for cvsend.
set -eu
HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../../../.." && pwd)
ALPINE=https://dl-cdn.alpinelinux.org/alpine/v3.25/
ARCH=aarch64
K=7.3.9-0-virt
CACHE="$HERE/cache"
WORK="$HERE/.work"
OUT="$HERE/out"
KERNEL=${KERNEL:-"$HERE/../out/arm64/Image"}
MKE2FS=${MKE2FS:-mke2fs}

[ -f "$KERNEL" ] || { echo "missing $KERNEL: build apps/macos/images first" >&2; exit 1; }
command -v "$MKE2FS" >/dev/null || { echo "mke2fs not found: install e2fsprogs or set MKE2FS" >&2; exit 1; }

mkdir -p "$CACHE/apk"
grep -v '^#' "$HERE/packages.lock" | while read -r sum repo file; do
  dest="$CACHE/apk/$file"
  if [ ! -f "$dest" ]; then
    curl -fsSL "$ALPINE$repo/$ARCH/$file" -o "$dest.part"
    mv "$dest.part" "$dest"
  fi
  echo "$sum  $dest" | shasum -a 256 -c - >/dev/null || {
    echo "checksum mismatch: $file" >&2
    rm -f "$dest"
    exit 1
  }
done

rm -rf "$WORK" && mkdir -p "$WORK/rootfs" "$OUT"
R="$WORK/rootfs"
grep -v '^#' "$HERE/packages.lock" | while read -r sum repo file; do
  tar -xzf "$CACHE/apk/$file" -C "$R" 2>/dev/null || true
done
rm -f "$R"/.PKGINFO "$R"/.SIGN.* "$R"/.pre-* "$R"/.post-* "$R"/.trigger
rm -rf "$R/boot"
install -m 0755 "$HERE/guest/login-init" "$R/sbin/login-init"
mkdir -p "$R/opt/cvbanner"
cp "$HERE"/guest/cvbanner/*.js "$HERE"/guest/cvbanner/manifest.json "$R/opt/cvbanner/"
(cd "$ROOT" && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags=-s -o "$R/opt/cvsend" ./guest/loginbox)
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

# initramfs: static busybox and the modules to mount the disk.
I="$WORK/initramfs"
mkdir -p "$I/bin" "$I/mod" "$I/dev" "$I/proc" "$I/sys" "$I/ro" "$I/rw" "$I/newroot"
cp "$R/bin/busybox.static" "$I/bin/busybox"
for m in kernel/lib/crc/crc16 kernel/fs/mbcache kernel/fs/jbd2/jbd2 kernel/fs/ext4/ext4 kernel/drivers/block/virtio_blk kernel/fs/overlayfs/overlay; do
  gunzip -c "$R/lib/modules/$K/$m.ko.gz" > "$I/mod/$(basename $m).ko"
done
cat > "$I/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t devtmpfs dev /dev
for m in crc16 mbcache jbd2 ext4 virtio_blk overlay; do /bin/busybox insmod /mod/$m.ko 2>/dev/null; done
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
cp "$KERNEL" "$OUT/Image"
(cd "$OUT" && shasum -a 256 Image initramfs.gz disk.img > SHA256SUMS)
rm -rf "$WORK"
ls -la "$OUT"
