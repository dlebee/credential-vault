#!/bin/sh
# Prove a built app serves only the pages it is bundled with: the binary
# must carry the digest of the bundle's ui folder (apps/bootsum, linked
# in by the Makefile). A binary without it refuses to start; one with
# another digest refuses these pages.
#   check-pagepin.sh <binary> <bundled ui folder>
set -eu

if [ "$#" -ne 2 ]; then
	echo "usage: check-pagepin.sh <binary> <ui folder>" >&2
	exit 2
fi
bin=$1
dir=$2
if [ ! -f "$bin" ]; then
	echo "check-pagepin: missing $bin" >&2
	exit 1
fi
sum=$(sh "$(dirname "$0")/page-pin.sh" "$dir")
if [ -z "$sum" ]; then
	echo "check-pagepin: no pages in $dir" >&2
	exit 1
fi
if ! LC_ALL=C grep -a -F -q "$sum" "$bin"; then
	echo "check-pagepin: $bin was not linked with the digest of $dir" >&2
	exit 1
fi
echo "check-pagepin: ok"
