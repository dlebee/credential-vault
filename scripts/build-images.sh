#!/bin/sh
# Builds the files every vault boots from, into build/images/:
#   Image         Alpine linux-virt 7.3.9 arm64 kernel (unpacked from EFI zboot)
#   initramfs.gz  the vault agent (src/guest/agent) as /init, 13 kernel modules,
#                 mke2fs (Alpine 3.25, musl) to format a new data disk, and the
#                 agent's own TLS roots (from the pinned certs runtime)
# There is no base image (lab e16): a vault is the kernel, this initramfs and
# its encrypted data disk. Plugins bring their runtimes (pinned Azure Linux 3
# RPMs in src/cmd/cv/manifest/runtimes.json) when they're added. No Docker.
# Every download is pinned by SHA-256.
set -eu
cd "$(dirname "$0")/.."
OUT=build/images
DL=build/downloads
mkdir -p "$OUT" "$DL/alpine" "$DL/rpm"
ALPINE=https://dl-cdn.alpinelinux.org/alpine/v3.25
fetch() { # url file sha256
  if [ ! -f "$DL/$2" ]; then curl -fsSL "$1" -o "$DL/$2.part" && mv "$DL/$2.part" "$DL/$2"; fi
  echo "$3  $DL/$2" | shasum -a 256 -c - >/dev/null || { echo "checksum mismatch: $2" >&2; rm -f "$DL/$2"; exit 1; }
}
fetch "$ALPINE/releases/aarch64/netboot/vmlinuz-virt" vmlinuz-virt 76c75d9e2f489ff3616ab70108891d4a5966e5dd96065a4bd17f0738c213e85a
fetch "$ALPINE/main/aarch64/linux-virt-7.3.9-r0.apk" linux-virt-7.3.9-r0.apk 252f96d434c05945501f4b55ede97b0160030dbd8ce9f177bfb5cf4fb1d2b8a5
# mke2fs and its musl libraries (lab e16, raw/alpine-mkfs-sha256.txt)
fetch "$ALPINE/main/aarch64/e2fsprogs-1.47.4-r0.apk" alpine/e2fsprogs-1.47.4-r0.apk 42169877705b9cf21d81ac258da3fd95bf11c27a34fb74e3a60fd6f2715e3bf7
fetch "$ALPINE/main/aarch64/e2fsprogs-libs-1.47.4-r0.apk" alpine/e2fsprogs-libs-1.47.4-r0.apk 7aa40ef1621ddafceba50b5f2a7c7936629fd302710816b355d8a0471e7098cd
fetch "$ALPINE/main/aarch64/libblkid-2.42.4-r3.apk" alpine/libblkid-2.42.4-r3.apk 6533b671a5eaa5c2ff6403c3ebaf4ee58edfda3ac2dff2273aa201103b89be14
fetch "$ALPINE/main/aarch64/libcom_err-1.47.4-r0.apk" alpine/libcom_err-1.47.4-r0.apk 423e33ca0772f9a0b889b3d566e5a4f197518580fe315b99e5d4ea4cd84ae266
fetch "$ALPINE/main/aarch64/libeconf-0.8.8-r0.apk" alpine/libeconf-0.8.8-r0.apk 9fc6f6a163a84104a09cea3bf2b482ccf011dd891ee181d5dba3d0288de50360
fetch "$ALPINE/main/aarch64/libuuid-2.42.4-r3.apk" alpine/libuuid-2.42.4-r3.apk 178ff521fb3bce904d3d4f3d6147dc5295379f9938fa82639c98a4605aa936dc
fetch "$ALPINE/main/aarch64/musl-1.2.6-r7.apk" alpine/musl-1.2.6-r7.apk 1940044c6e276d36caa76b930eed6b091509c0e016c8bad63ca7f39937bc25ec

# Kernel: the arm64 vmlinuz is EFI zboot; Virtualization.framework wants the raw Image.
python3 -I - "$DL/vmlinuz-virt" "$OUT/Image" <<'PY'
import gzip, struct, sys
d = open(sys.argv[1], 'rb').read()
assert d[:2] == b'MZ' and d[4:8] == b'zimg', 'not an EFI zboot kernel'
off, size = struct.unpack('<II', d[8:16])
open(sys.argv[2], 'wb').write(gzip.decompress(d[off:off + size]))
PY

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/root/mods" "$T/apk" "$T/alp"
R="$T/root"
# The modules the agent loads, in load order.
tar -xzf "$DL/linux-virt-7.3.9-r0.apk" -C "$T/apk" 2>/dev/null || true
K="$T/apk/lib/modules/7.3.9-0-virt/kernel"
for m in net/vmw_vsock/vsock net/vmw_vsock/vmw_vsock_virtio_transport_common net/vmw_vsock/vmw_vsock_virtio_transport \
         drivers/block/virtio_blk lib/crc/crc16 crypto/crc32c-cryptoapi fs/mbcache fs/jbd2/jbd2 fs/ext4/ext4 \
         fs/overlayfs/overlay security/keys/encrypted-keys/encrypted-keys drivers/md/dm-mod drivers/md/dm-crypt; do
  gunzip -c "$K/$m.ko.gz" > "$R/mods/$(basename "$m").ko"
done
# mke2fs with musl, only to format a new data disk.
for f in "$DL"/alpine/*.apk; do tar -xzf "$f" -C "$T/alp" 2>/dev/null || true; done
mkdir -p "$R/sbin" "$R/lib" "$R/usr/lib" "$R/etc/ssl/certs" "$R/run" "$R/cvrw" "$R/tmp"
cp "$T/alp/sbin/mke2fs" "$R/sbin/"
cp "$T/alp/etc/mke2fs.conf" "$R/etc/"
cp -P "$T/alp/lib/ld-musl-aarch64.so.1" "$R/lib/"
[ -e "$T/alp/lib/libc.musl-aarch64.so.1" ] && cp -P "$T/alp/lib/libc.musl-aarch64.so.1" "$R/lib/"
for l in libblkid.so.1 libcom_err.so.2 libe2p.so.2 libeconf.so.0 libext2fs.so.2 libuuid.so.1; do cp -L "$T/alp/usr/lib/$l" "$R/usr/lib/$l"; done
# The agent's own TLS roots (git HTTPS proxy, kubelogin, client-go): the
# same Microsoft roots as the certs runtime, so the agent needs no runtime.
go run ./src/cmd/cv-runtimes ca-bundle src/cmd/cv/manifest/runtimes.json "$DL/rpm" "$R/etc/ssl/certs/ca-certificates.crt"
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags='-s -w' -o "$R/init" ./src/guest/agent
(cd "$R" && find . | cpio -o --format newc 2>/dev/null | gzip -9) > "$OUT/initramfs.gz"
rm -f "$OUT/base.ext4" # from builds before lab e16
shasum -a 256 "$OUT"/Image "$OUT"/initramfs.gz > "$OUT/SHA256SUMS"
ls -lh "$OUT"
