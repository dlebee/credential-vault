#!/bin/sh
# Prove third_party/vz is github.com/Code-Hex/vz/v3 v3.8.0 plus vz.patch and
# nothing else. It compares with a fresh download, never the shared module
# cache, and only after that download has the hash below.
set -eu
version=v3.8.0
# The module's hash as go.sum records it.
sum='h1:wgOH3VY0le5fP3VPQFBf6wls8jSqzK5Haq/qIoO6pb4='

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
info=$(cd "$tmp" && GOWORK=off GOFLAGS=-modcacherw GOMODCACHE="$tmp/mod" \
	go mod download -json "github.com/Code-Hex/vz/v3@$version") || { echo "vz: download failed" >&2; exit 1; }
field() { printf '%s\n' "$info" | sed -n 's/^[[:space:]]*"'"$1"'": "\(.*\)",*$/\1/p'; }
if [ "$(field Sum)" != "$sum" ]; then
	echo "vz: the download has hash $(field Sum), not $sum" >&2
	exit 1
fi
a=$(field Dir)
[ -d "$a" ] || { echo "vz: download failed" >&2; exit 1; }
patch -s -p1 -d "$a" < "$here/vz.patch"

cd "$here"
n=0
for f in $(find . ! -type d ! -path ./check.sh ! -path ./vz.patch ! -path ./PATCH.md); do
	if [ -L "$f" ] || ! cmp "$f" "$a/$f"; then
		echo "vz: $f is not from $version" >&2
		exit 1
	fi
	n=$((n + 1))
done
# Every source file the package builds from must be here too.
for f in "$a"/*.go "$a"/*.m "$a"/*.h; do
	b=$(basename "$f")
	case "$b" in *_test.go) continue ;; esac
	[ -f "$b" ] || { echo "vz: $b is missing" >&2; exit 1; }
done
echo "vz: $n files match $version plus vz.patch"
