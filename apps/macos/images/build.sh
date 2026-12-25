#!/bin/sh
# Builds the files every vault boots from, into apps/macos/images/out/:
#   arm64/Image, arm64/initramfs.gz     Apple silicon (required)
#   amd64/vmlinuz, amd64/initramfs.gz   Intel, when the packages unpack
#   Image or vmlinuz, initramfs.gz      copies for the Mac it is for: ARCH=arm64
#                                      or amd64, default this Mac's
#
# There is no base image (lab e16): a vault is the kernel, this initramfs
# and its encrypted LUKS2 disk. /init is apps/macos/images/init, which
# starts the rewrite guest agent and supervisor.
#
# Every download is pinned by SHA-256 and cached under cache/.
set -eu
HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../../.." && pwd)
OUT="$HERE/out"
DL="$HERE/cache"
ALPINE=https://dl-cdn.alpinelinux.org/alpine/v3.25
mkdir -p "$OUT" "$DL/aarch64" "$DL/x86_64"

fetch() { # url file sha256
  dest="$DL/$2"
  if [ ! -f "$dest" ]; then
    mkdir -p "$(dirname "$dest")"
    curl -fsSL "$1" -o "$dest.part"
    mv "$dest.part" "$dest"
  fi
  echo "$3  $dest" | shasum -a 256 -c - >/dev/null || {
    echo "checksum mismatch: $2" >&2
    rm -f "$dest"
    exit 1
  }
}

# Kernel 7.3.11 from Alpine 3.25. The kernel and its modules come from the
# same linux-virt package (boot/vmlinuz-virt is the file netboot ships), so
# they always match. Alpine keeps only the newest package revision in main:
# when this 404s, pin the new revision and its SHA-256.
KVER=7.3.11
KREL=r0
fetch "$ALPINE/main/aarch64/linux-virt-$KVER-$KREL.apk" aarch64/linux-virt-$KVER-$KREL.apk 4562d3208109d16b778cc01842be2c3372d4b7a9d57c34b410e130fd27ac74ee
fetch "$ALPINE/main/aarch64/cryptsetup-2.8.8-r0.apk" aarch64/cryptsetup-2.8.8-r0.apk 8d0506a83176fe3fa93c56e535d98071bad388769c090a40b775e6a9f71d4af8
fetch "$ALPINE/main/aarch64/cryptsetup-libs-2.8.8-r0.apk" aarch64/cryptsetup-libs-2.8.8-r0.apk d1195283a7e725aa76bed732678622a4ecf499e18aab26f90adee3742a04b7be
fetch "$ALPINE/main/aarch64/device-mapper-libs-2.03.44-r1.apk" aarch64/device-mapper-libs-2.03.44-r1.apk f22ed416621e855832f6ed8e44459cc57913d624f36cef8f6e4cab688b20c580
fetch "$ALPINE/main/aarch64/json-c-0.19-r1.apk" aarch64/json-c-0.19-r1.apk 656d8b22248a1fb87da98710d559dc927892a00088e9e9b46341045ea3767ec0
fetch "$ALPINE/main/aarch64/popt-1.19-r4.apk" aarch64/popt-1.19-r4.apk dd9cbd2ab165f5b1996b664110b0b9ca4f36c3f6c4f697ea80dfb1feb24e5eda
fetch "$ALPINE/main/aarch64/libcrypto3-3.5.10-r0.apk" aarch64/libcrypto3-3.5.10-r0.apk 9f0041b9f4cebf0399316e305523bf36cc68db124c4ccfec9de989c7bf39b4ae
fetch "$ALPINE/main/aarch64/argon2-libs-20190702-r5.apk" aarch64/argon2-libs-20190702-r5.apk 877c117a06c4cf74047cd0afe9ff070dc13f7c33d27f96e33d435c1e9188c0ee
fetch "$ALPINE/main/aarch64/libblkid-2.42.4-r3.apk" aarch64/libblkid-2.42.4-r3.apk 6533b671a5eaa5c2ff6403c3ebaf4ee58edfda3ac2dff2273aa201103b89be14
fetch "$ALPINE/main/aarch64/libuuid-2.42.4-r3.apk" aarch64/libuuid-2.42.4-r3.apk 178ff521fb3bce904d3d4f3d6147dc5295379f9938fa82639c98a4605aa936dc
fetch "$ALPINE/main/aarch64/libmount-2.42.4-r3.apk" aarch64/libmount-2.42.4-r3.apk 1bf855470db4d8d7c2e0ecc64481fee827b84b4f690a9d249a7b87ef4b96a2cf
fetch "$ALPINE/main/aarch64/e2fsprogs-1.47.4-r0.apk" aarch64/e2fsprogs-1.47.4-r0.apk 42169877705b9cf21d81ac258da3fd95bf11c27a34fb74e3a60fd6f2715e3bf7
fetch "$ALPINE/main/aarch64/e2fsprogs-libs-1.47.4-r0.apk" aarch64/e2fsprogs-libs-1.47.4-r0.apk 7aa40ef1621ddafceba50b5f2a7c7936629fd302710816b355d8a0471e7098cd
fetch "$ALPINE/main/aarch64/libcom_err-1.47.4-r0.apk" aarch64/libcom_err-1.47.4-r0.apk 423e33ca0772f9a0b889b3d566e5a4f197518580fe315b99e5d4ea4cd84ae266
fetch "$ALPINE/main/aarch64/libeconf-0.8.8-r0.apk" aarch64/libeconf-0.8.8-r0.apk 9fc6f6a163a84104a09cea3bf2b482ccf011dd891ee181d5dba3d0288de50360
fetch "$ALPINE/main/aarch64/musl-1.2.6-r7.apk" aarch64/musl-1.2.6-r7.apk 1940044c6e276d36caa76b930eed6b091509c0e016c8bad63ca7f39937bc25ec
fetch "$ALPINE/main/aarch64/busybox-static-1.38.0-r13.apk" aarch64/busybox-static-1.38.0-r13.apk 7b67f19e3bda637873475a1e7073c6f5e380ec34e12065865c58b9e308afdbcb

fetch "$ALPINE/main/x86_64/linux-virt-$KVER-$KREL.apk" x86_64/linux-virt-$KVER-$KREL.apk f74b08817b02fba8ec093c3c56f637b40bc6e059fc4543b404e67883f63654b6
fetch "$ALPINE/main/x86_64/cryptsetup-2.8.8-r0.apk" x86_64/cryptsetup-2.8.8-r0.apk 40d01818c32c96ca79f4dafc540a6fe45bb2f3324da759c1d682235ab699d3e8
fetch "$ALPINE/main/x86_64/cryptsetup-libs-2.8.8-r0.apk" x86_64/cryptsetup-libs-2.8.8-r0.apk e74f5c087957bedfa6d79aba3e16ad19610bc8ae5ef75884fd565d9757f5f1f7
fetch "$ALPINE/main/x86_64/device-mapper-libs-2.03.44-r1.apk" x86_64/device-mapper-libs-2.03.44-r1.apk ac743ff1f5fa0865ceb6b16f138547e73a307ba1023f4d5d85f5db1fb0511af8
fetch "$ALPINE/main/x86_64/json-c-0.19-r1.apk" x86_64/json-c-0.19-r1.apk 98e06877914b4be55a922345ebd00afe50e3f26d805744365b557f2969d2ec42
fetch "$ALPINE/main/x86_64/popt-1.19-r4.apk" x86_64/popt-1.19-r4.apk 40364d9bb427a5932910cbde17d2bee9d1578f86305105ececea0d2b885e5a43
fetch "$ALPINE/main/x86_64/libcrypto3-3.5.10-r0.apk" x86_64/libcrypto3-3.5.10-r0.apk 9c3030ec11ed1e93de79ed2075e2621d3f40595581df91fe75935d70b68a7b1a
fetch "$ALPINE/main/x86_64/argon2-libs-20190702-r5.apk" x86_64/argon2-libs-20190702-r5.apk 45de662c8629b9d0ef25faa1e9f142552eb2c3bc0381ab0497421942f3157659
fetch "$ALPINE/main/x86_64/libblkid-2.42.4-r3.apk" x86_64/libblkid-2.42.4-r3.apk 8d8dba04a09fb82112933432d3e254b6a11a4f12022da3845eb4a50772a7e03a
fetch "$ALPINE/main/x86_64/libuuid-2.42.4-r3.apk" x86_64/libuuid-2.42.4-r3.apk d1a8276a8f57514f5a35dc8fca7b6ecea109ce5f6e228ebd6278eca5aa8ec561
fetch "$ALPINE/main/x86_64/libmount-2.42.4-r3.apk" x86_64/libmount-2.42.4-r3.apk a00a33f48275be8fc56011524c9ea0451be7de8d146d908a1d94dd7068ca2d23
fetch "$ALPINE/main/x86_64/e2fsprogs-1.47.4-r0.apk" x86_64/e2fsprogs-1.47.4-r0.apk 36aee186fa374692a3450e36da5aad3c89730a26bed9c12721514ba76c07b8d9
fetch "$ALPINE/main/x86_64/e2fsprogs-libs-1.47.4-r0.apk" x86_64/e2fsprogs-libs-1.47.4-r0.apk fcb06a8568fda76828ce397e9b521cb30161adb9d9aebb93fd32784caaf810d5
fetch "$ALPINE/main/x86_64/libcom_err-1.47.4-r0.apk" x86_64/libcom_err-1.47.4-r0.apk cabba48c794d9cf74f74b6d2455c3337ccda190aa328e3ddc51f3c920b72a1cf
fetch "$ALPINE/main/x86_64/libeconf-0.8.8-r0.apk" x86_64/libeconf-0.8.8-r0.apk fc55659af035ee48370ec45d60e14d4c5d4aa332fd9836663216e96663fce587
fetch "$ALPINE/main/x86_64/musl-1.2.6-r7.apk" x86_64/musl-1.2.6-r7.apk 0edad905e671af26699520066eef10cb49d07345fe4d9752c16aa1219f9cd664
fetch "$ALPINE/main/x86_64/busybox-static-1.38.0-r13.apk" x86_64/busybox-static-1.38.0-r13.apk 5822fd18865b838db1b7a803084e9c54c72055d6d471d2482ac2444315a6a41d

unpack_apk() { # apk dest
  tar -xzf "$1" -C "$2" 2>/dev/null || true
}

copy_lib() { # extracted name dest-root
  src=""
  for d in usr/lib lib usr/lib64; do
    if [ -e "$1/$d/$2" ]; then
      src="$1/$d/$2"
      break
    fi
  done
  if [ -z "$src" ]; then
    echo "missing library $2" >&2
    exit 1
  fi
  mkdir -p "$3/usr/lib"
  cp -L "$src" "$3/usr/lib/$2"
}

build_arch() { # alpine-arch goarch kernel-out
  alpine=$1
  goarch=$2
  kout=$3
  dest="$OUT/$goarch"
  mkdir -p "$dest"
  T=$(mktemp -d)
  mkdir -p "$T/apk" "$T/root/mods" "$T/root/bin" "$T/root/sbin" "$T/root/lib" \
    "$T/root/usr/lib" "$T/root/etc" "$T/root/run" "$T/root/tmp" "$T/root/root" \
    "$T/root/dev" "$T/root/proc" "$T/root/sys"
  R="$T/root"

  unpack_apk "$DL/$alpine/linux-virt-$KVER-$KREL.apk" "$T/apk"
  cp "$T/apk/boot/vmlinuz-virt" "$T/vmlinuz-virt"
  K="$T/apk/lib/modules/$KVER-0-virt/kernel"
  for m in net/vmw_vsock/vsock net/vmw_vsock/vmw_vsock_virtio_transport_common net/vmw_vsock/vmw_vsock_virtio_transport \
           drivers/block/virtio_blk drivers/virtio/virtio_mmio drivers/virtio/virtio_pci \
           drivers/char/hw_random/virtio-rng lib/crc/crc16 crypto/crc32c-cryptoapi \
           fs/mbcache fs/jbd2/jbd2 fs/ext4/ext4 fs/overlayfs/overlay \
           security/keys/encrypted-keys/encrypted-keys drivers/md/dm-mod drivers/md/dm-crypt \
           crypto/cryptd crypto/authenc crypto/essiv lib/crypto/gf128mul arch/arm64/crypto/aes-ce-blk arch/x86/crypto/aesni-intel \
           drivers/char/hw_random/rng-core; do
    if [ -f "$K/$m.ko.gz" ]; then
      gunzip -c "$K/$m.ko.gz" > "$R/mods/$(basename "$m").ko"
    elif [ -f "$K/$m.ko" ]; then
      cp "$K/$m.ko" "$R/mods/$(basename "$m").ko"
    fi
  done
  rm -rf "$T/apk"
  mkdir -p "$T/apk"

  for apk in cryptsetup-2.8.8-r0 cryptsetup-libs-2.8.8-r0 device-mapper-libs-2.03.44-r1 \
             json-c-0.19-r1 popt-1.19-r4 libcrypto3-3.5.10-r0 argon2-libs-20190702-r5 \
             libblkid-2.42.4-r3 libuuid-2.42.4-r3 libmount-2.42.4-r3 \
             e2fsprogs-1.47.4-r0 e2fsprogs-libs-1.47.4-r0 libcom_err-1.47.4-r0 \
             libeconf-0.8.8-r0 musl-1.2.6-r7; do
    unpack_apk "$DL/$alpine/${apk}.apk" "$T/apk"
  done
  if [ "$alpine" = aarch64 ]; then
    unpack_apk "$DL/$alpine/busybox-static-1.38.0-r13.apk" "$T/apk"
    cp -P "$T/apk/lib/ld-musl-aarch64.so.1" "$R/lib/"
    [ -e "$T/apk/lib/libc.musl-aarch64.so.1" ] && cp -P "$T/apk/lib/libc.musl-aarch64.so.1" "$R/lib/"
  else
    unpack_apk "$DL/$alpine/busybox-static-1.38.0-r13.apk" "$T/apk"
    cp -P "$T/apk/lib/ld-musl-x86_64.so.1" "$R/lib/"
    [ -e "$T/apk/lib/libc.musl-x86_64.so.1" ] && cp -P "$T/apk/lib/libc.musl-x86_64.so.1" "$R/lib/"
  fi

  cp "$T/apk/sbin/cryptsetup" "$R/sbin/"
  cp "$T/apk/sbin/mke2fs" "$R/sbin/"
  cp "$T/apk/etc/mke2fs.conf" "$R/etc/"
  cp "$T/apk/bin/busybox.static" "$R/bin/busybox"
  chmod 755 "$R/bin/busybox" "$R/sbin/cryptsetup" "$R/sbin/mke2fs"
  for app in mount umount mkdir mknod ln cat sync sleep; do
    ln -sf busybox "$R/bin/$app"
  done
  for l in libcryptsetup.so.12 libdevmapper.so.1.02 libjson-c.so.5 libpopt.so.0 \
           libcrypto.so.3 libargon2.so.1 libblkid.so.1 libuuid.so.1 libmount.so.1 \
           libcom_err.so.2 libe2p.so.2 libeconf.so.0 libext2fs.so.2 libss.so.2; do
    copy_lib "$T/apk" "$l" "$R"
  done

  (cd "$ROOT" && GOOS=linux GOARCH="$goarch" CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$R/init" ./apps/macos/images/init)
  chmod 755 "$R/init"
  (cd "$R" && find . | cpio -o --format newc 2>/dev/null | gzip -9) > "$dest/initramfs.gz"

  if [ "$goarch" = arm64 ]; then
    python3 -I - "$T/vmlinuz-virt" "$dest/Image" <<'PY'
import gzip, struct, sys
d = open(sys.argv[1], 'rb').read()
assert d[:2] == b'MZ' and d[4:8] == b'zimg', 'not an EFI zboot kernel'
off, size = struct.unpack('<II', d[8:16])
open(sys.argv[2], 'wb').write(gzip.decompress(d[off:off + size]))
PY
  else
    cp "$T/vmlinuz-virt" "$dest/vmlinuz"
  fi
  rm -rf "$T"
  echo "built $dest"
}

build_arch aarch64 arm64 Image
build_arch x86_64 amd64 vmlinuz

rm -f "$OUT/Image" "$OUT/vmlinuz" "$OUT/initramfs.gz"
case "${ARCH:-$(uname -m)}" in
  arm64|aarch64)
    cp "$OUT/arm64/Image" "$OUT/Image"
    cp "$OUT/arm64/initramfs.gz" "$OUT/initramfs.gz"
    ;;
  x86_64|amd64)
    cp "$OUT/amd64/vmlinuz" "$OUT/vmlinuz"
    cp "$OUT/amd64/initramfs.gz" "$OUT/initramfs.gz"
    ;;
  *) echo "ARCH must be arm64 or amd64" >&2; exit 1 ;;
esac
(cd "$OUT" && find . -type f ! -name SHA256SUMS | sort | xargs shasum -a 256) > "$OUT/SHA256SUMS"
ls -lh "$OUT" "$OUT/arm64" "$OUT/amd64"
