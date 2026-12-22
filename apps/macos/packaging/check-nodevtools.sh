#!/bin/sh
# Prove a release binary was built with -tags production: any other build of
# Wails turns on web inspection and its development server support.
set -eu

[ "$#" -eq 1 ] && [ -f "$1" ] || { echo "usage: check-nodevtools.sh <binary>" >&2; exit 2; }

nm=$(go tool nm "$1" 2>/dev/null || true)
if ! printf '%s\n' "$nm" | grep -F 'github.com/wailsapp/wails/v3/pkg/application.' >/dev/null; then
	echo "check-nodevtools: no Wails symbols found in $1" >&2
	exit 1
fi
if printf '%s\n' "$nm" | grep -F 'windowEnableDevTools' >/dev/null; then
	echo "check-nodevtools: $1 has web developer tools" >&2
	exit 1
fi
echo "check-nodevtools: ok"
