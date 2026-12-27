#!/bin/sh
# Prints the digest of the app's pages in the form the app is linked with
# (apps/bootsum, "pages"): the SHA-256 of one line per file under the
# folder, sorted by path,
#   <sha256 of the file>  <path>
# The app reads its pages once at start, checks them against this digest
# and serves only what it checked.
#   page-pin.sh <ui folder>
# Prints nothing when the pages are not built; a packaged app linked
# without the digest refuses to start, and check-pagepin.sh fails.
set -eu

if [ "$#" -ne 1 ]; then
	echo "usage: page-pin.sh <ui folder>" >&2
	exit 2
fi
dir=$1
if [ ! -f "$dir/index.html" ]; then
	exit 0
fi
cd "$dir"
# The app refuses a folder with anything but files and folders in it, and
# a path with a line break or a backslash has no place in the list.
odd=$(find . ! -type f ! -type d -print; find . -name '*\\*' -print; find . -name '*
*' -print)
if [ -n "$odd" ]; then
	echo "page-pin: not plain files in $dir:" >&2
	printf '%s\n' "$odd" >&2
	exit 1
fi
find . -type f ! -name .DS_Store -print | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do
	printf '%s  %s\n' "$(shasum -a 256 "$f" | cut -d' ' -f1)" "$f"
done | shasum -a 256 | cut -d' ' -f1
