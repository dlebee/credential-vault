#!/bin/sh
# Builds the files every vault boots from, into build/images/:
#   Image         Alpine linux-virt 7.3.9 arm64 kernel (unpacked from EFI zboot)
#   initramfs.gz  the vault agent (src/guest/agent) as /init, plus 13 kernel modules
#   base.ext4     read-only system: minimal Azure Linux 3 with git (about 175 MB,
#                 lab e14). No plugin tools: they're installed per vault, from
#                 files the engine downloads on the Mac (src/cmd/cv/install.go).
# Needs Docker for base.ext4. Downloads are pinned by SHA-256.
set -eu
cd "$(dirname "$0")/.."
OUT=build/images
DL=build/downloads
mkdir -p "$OUT" "$DL"
ALPINE=https://dl-cdn.alpinelinux.org/alpine/v3.25
fetch() { # url file sha256
  if [ ! -f "$DL/$2" ]; then curl -fsSL "$1" -o "$DL/$2"; fi
  echo "$3  $DL/$2" | shasum -a 256 -c - >/dev/null || { echo "checksum mismatch: $2" >&2; rm -f "$DL/$2"; exit 1; }
}
fetch "$ALPINE/releases/aarch64/netboot/vmlinuz-virt" vmlinuz-virt 76c75d9e2f489ff3616ab70108891d4a5966e5dd96065a4bd17f0738c213e85a
fetch "$ALPINE/main/aarch64/linux-virt-7.3.9-r0.apk" linux-virt-7.3.9-r0.apk 252f96d434c05945501f4b55ede97b0160030dbd8ce9f177bfb5cf4fb1d2b8a5

# Kernel: the arm64 vmlinuz is EFI zboot; Virtualization.framework wants the raw Image.
python3 -I - "$DL/vmlinuz-virt" "$OUT/Image" <<'PY'
import gzip, struct, sys
d = open(sys.argv[1], 'rb').read()
assert d[:2] == b'MZ' and d[4:8] == b'zimg', 'not an EFI zboot kernel'
off, size = struct.unpack('<II', d[8:16])
open(sys.argv[2], 'wb').write(gzip.decompress(d[off:off + size]))
PY

# Initramfs: the agent plus the modules it loads, in load order.
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/mods" "$T/apk"
tar -xzf "$DL/linux-virt-7.3.9-r0.apk" -C "$T/apk" 2>/dev/null || true
K="$T/apk/lib/modules/7.3.9-0-virt/kernel"
for m in net/vmw_vsock/vsock net/vmw_vsock/vmw_vsock_virtio_transport_common net/vmw_vsock/vmw_vsock_virtio_transport \
         drivers/block/virtio_blk lib/crc/crc16 crypto/crc32c-cryptoapi fs/mbcache fs/jbd2/jbd2 fs/ext4/ext4 \
         fs/overlayfs/overlay security/keys/encrypted-keys/encrypted-keys drivers/md/dm-mod drivers/md/dm-crypt; do
  gunzip -c "$K/$m.ko.gz" > "$T/mods/$(basename "$m").ko"
done
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags='-s -w' -o "$T/init" ./src/guest/agent
(cd "$T" && rm -rf apk && find . | cpio -o --format newc 2>/dev/null | gzip -9) > "$OUT/initramfs.gz"

# Base system: build once; rebuild with REBUILD_BASE=1.
if [ ! -f "$OUT/base.ext4" ] || [ "${REBUILD_BASE:-}" = 1 ]; then
  docker build --platform linux/arm64 -q -t credential-vault-base images/base >/dev/null
  CID=$(docker create --platform linux/arm64 credential-vault-base /bin/true)
  docker export "$CID" -o "$T/rootfs.tar"
  docker rm "$CID" >/dev/null
  docker run --rm --platform linux/arm64 -v "$T":/w -v "$PWD/$OUT":/o credential-vault-base sh -c \
    'mkdir /r && tar -xf /w/rootfs.tar -C /r && rm -f /r/.dockerenv && SZ=$(du -sm /r | cut -f1) && rm -f /o/base.ext4 && truncate -s $((SZ*13/10+200))M /o/base.ext4 && mkfs.ext4 -q -L cvbase -d /r /o/base.ext4'
fi
shasum -a 256 "$OUT"/Image "$OUT"/initramfs.gz "$OUT"/base.ext4 > "$OUT/SHA256SUMS"
ls -lh "$OUT"
