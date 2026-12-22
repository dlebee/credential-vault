#!/bin/sh
# Builds libcbor, OpenSSL (libcrypto only) and libfido2 as static archives
# for macOS 13.3, from the pinned, hash-checked sources in manifest.txt.
# ARCH=arm64 (Apple silicon) or amd64 (Intel); default arm64.
#
#   third_party/fido2/build.sh <out-dir>      # out-dir/lib/*.a, out-dir/include
#
# CV_FIDO2_FROM="<prefix> <prefix>..." copies the archives and headers from
# prefixes that already hold them (lib/libfido2.a, lib/libcbor.a,
# lib/libcrypto.a) instead of downloading and building. Used offline.
set -eu
case "${ARCH:-arm64}" in
arm64) march=arm64 ossl=darwin64-arm64-cc ;;
amd64) march=x86_64 ossl=darwin64-x86_64-cc ;;
*) echo "build.sh: ARCH must be arm64 or amd64" >&2; exit 1 ;;
esac
out=${1:?usage: build.sh <out-dir>}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out/lib" "$out/include"
out=$(cd "$out" && pwd)

if [ -n "${CV_FIDO2_FROM:-}" ]; then
	for p in $CV_FIDO2_FROM; do
		for a in libfido2 libcbor libcrypto; do
			[ -f "$p/lib/$a.a" ] && cp "$p/lib/$a.a" "$out/lib/"
		done
		[ -d "$p/include" ] && cp -R "$p/include/." "$out/include/"
	done
	for a in libfido2 libcbor libcrypto; do
		[ -f "$out/lib/$a.a" ] || { echo "build.sh: $a.a not found in CV_FIDO2_FROM" >&2; exit 1; }
	done
	echo "fido2 libs copied to $out"
	exit 0
fi

export MACOSX_DEPLOYMENT_TARGET=13.3
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fetch() { # name -> $work/name.tar.gz, verified
	line=$(grep "^$1 " "$here/manifest.txt")
	url=$(echo "$line" | awk '{print $2}'); sum=$(echo "$line" | awk '{print $3}')
	curl -fsSL --max-time 300 -o "$work/$1.tar.gz" "$url"
	echo "$sum  $work/$1.tar.gz" | shasum -a 256 -c >/dev/null || { echo "build.sh: $1 does not match its pinned hash" >&2; exit 1; }
	mkdir -p "$work/$1" && tar xzf "$work/$1.tar.gz" -C "$work/$1" --strip-components=1
}
cb="$work/prefix"
fetch libcbor-0.14.0
# No link-time optimisation: it leaves LLVM bitcode in the archive, which Go
# 1.26.12 and newer refuse to link (cgo takes Mach-O objects only).
cmake -S "$work/libcbor-0.14.0" -B "$work/cbor-b" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DWITH_TESTS=OFF -DWITH_EXAMPLES=OFF \
	-DCMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE=OFF \
	-DCMAKE_OSX_ARCHITECTURES=$march -DCMAKE_OSX_DEPLOYMENT_TARGET=13.3 -DCMAKE_INSTALL_PREFIX="$cb" >/dev/null
cmake --build "$work/cbor-b" -j8 >/dev/null && cmake --install "$work/cbor-b" >/dev/null
fetch openssl-3.6.4
( cd "$work/openssl-3.6.4" && ./Configure $ossl no-shared no-tests no-docs no-apps --prefix="$cb" --libdir=lib >/dev/null \
	&& make -j8 build_libs >/dev/null 2>&1 && make install_dev >/dev/null 2>&1 )
fetch libfido2-1.17.0
# libfido2 builds with -Werror; OpenSSL 3 marks the HMAC_* calls it still
# uses as deprecated. Those stay warnings, every other warning stays an error.
cmake -S "$work/libfido2-1.17.0" -B "$work/fido-b" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON \
	-DBUILD_EXAMPLES=OFF -DBUILD_TOOLS=OFF -DBUILD_MANPAGES=OFF -DBUILD_TESTS=OFF \
	-DCMAKE_OSX_ARCHITECTURES=$march -DCMAKE_OSX_DEPLOYMENT_TARGET=13.3 -DCMAKE_PREFIX_PATH="$cb" \
	-DCMAKE_C_FLAGS="-Wno-error=deprecated-declarations" \
	-DOPENSSL_ROOT_DIR="$cb" -DOPENSSL_USE_STATIC_LIBS=ON -DCMAKE_INSTALL_PREFIX="$cb" >/dev/null
cmake --build "$work/fido-b" -j8 >/dev/null && cmake --install "$work/fido-b" >/dev/null
cp "$cb/lib/libfido2.a" "$cb/lib/libcbor.a" "$cb/lib/libcrypto.a" "$out/lib/"
cp -R "$cb/include/." "$out/include/"
echo "fido2 libs built in $out"
