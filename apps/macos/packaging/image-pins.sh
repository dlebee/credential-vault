#!/bin/sh
# Prints the vault images' digests in the form the app is linked with
# (apps/bootsum): "Image:<sha256>,initramfs.gz:<sha256>". The app boots only
# files with these digests.
#   image-pins.sh <images dir> <arm64|amd64>
# Prints nothing when the images are not built; a packaged app linked
# without digests refuses to start a vault, and check-imagepins.sh fails.
set -eu

if [ "$#" -ne 2 ]; then
	echo "usage: image-pins.sh <images dir> <arm64|amd64>" >&2
	exit 2
fi
dir=$1
case "$2" in
	arm64) kernel=Image ;;
	amd64) kernel=vmlinuz ;;
	*) echo "image-pins: arch must be arm64 or amd64" >&2; exit 2 ;;
esac
if [ ! -f "$dir/$2/$kernel" ] || [ ! -f "$dir/$2/initramfs.gz" ]; then
	exit 0
fi
sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
printf '%s:%s,initramfs.gz:%s\n' "$kernel" "$(sum "$dir/$2/$kernel")" "$(sum "$dir/$2/initramfs.gz")"
