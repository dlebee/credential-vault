#!/bin/sh
# Prove a built app boots only the vault images it is bundled with: the
# binary must carry the SHA-256 of the kernel and the initramfs in the
# bundle (apps/bootsum, linked in by the Makefile). A binary without them
# refuses to start a vault; one with other digests refuses these images.
#   check-imagepins.sh <binary> <bundled images dir> <arm64|amd64>
set -eu

if [ "$#" -ne 3 ]; then
	echo "usage: check-imagepins.sh <binary> <images dir> <arm64|amd64>" >&2
	exit 2
fi
bin=$1
dir=$2
case "$3" in
	arm64) kernel=Image ;;
	amd64) kernel=vmlinuz ;;
	*) echo "check-imagepins: arch must be arm64 or amd64" >&2; exit 2 ;;
esac
if [ ! -f "$bin" ]; then
	echo "check-imagepins: missing $bin" >&2
	exit 1
fi

fail=0
for name in "$kernel" initramfs.gz; do
	# The app boots the copy at the top of the folder when there is one,
	# else the one in the architecture's folder.
	file="$dir/$name"
	[ -f "$file" ] || file="$dir/$3/$name"
	if [ ! -f "$file" ]; then
		echo "check-imagepins: $name is not in $dir" >&2
		fail=1
		continue
	fi
	sum=$(shasum -a 256 "$file" | cut -d' ' -f1)
	if ! LC_ALL=C grep -a -F -q "$name:$sum" "$bin"; then
		echo "check-imagepins: $bin was not linked with the digest of $file" >&2
		fail=1
	fi
done

if [ "$fail" -ne 0 ]; then
	exit 1
fi
echo "check-imagepins: ok"
