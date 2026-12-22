#!/bin/sh
# Prove third_party/vz is github.com/Code-Hex/vz/v3 v3.8.0 plus vz.patch and
# nothing else. Go checks the download against its public checksum database.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
dir=$(cd "$tmp" && GOWORK=off go mod download -json github.com/Code-Hex/vz/v3@v3.8.0 | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",*$/\1/p')
[ -d "$dir" ] || { echo "vz: download failed" >&2; exit 1; }
mkdir "$tmp/a"
cp -R "$dir/." "$tmp/a/"
chmod -R u+w "$tmp/a"
patch -s -p1 -d "$tmp/a" < "$here/vz.patch"
cd "$here"
n=0
for f in $(find . -type f ! -name check.sh ! -name vz.patch ! -name PATCH.md); do
	cmp "$f" "$tmp/a/$f" || exit 1
	n=$((n + 1))
done
# Every source file the package builds from must be here too.
for f in "$tmp"/a/*.go "$tmp"/a/*.m "$tmp"/a/*.h; do
	b=$(basename "$f")
	case "$b" in *_test.go) continue ;; esac
	[ -f "$b" ] || { echo "vz: $b is missing" >&2; exit 1; }
done
echo "vz: $n files match v3.8.0 plus vz.patch"
