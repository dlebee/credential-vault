#!/bin/sh
# Prove a release binary contains no fakes, no wstest bridge, and no
# Playwright /__test/ strings. Same idea as core/bridge/wstest/scripts/check-nofakes.sh
# and core/fakes/*/scripts/check-nofakes.sh, applied to an already-built file.
set -eu

if [ "$#" -lt 1 ]; then
	echo "usage: check-nofakes.sh <binary> [binary...]" >&2
	exit 2
fi

fail=0
for bin in "$@"; do
	if [ ! -f "$bin" ]; then
		echo "check-nofakes: missing $bin" >&2
		exit 1
	fi
	nm=$(go tool nm "$bin" 2>/dev/null || true)
	if [ -z "$nm" ]; then
		echo "check-nofakes: go tool nm produced no symbols for $bin" >&2
		fail=1
		continue
	fi
	if printf '%s\n' "$nm" | grep -F 'github.com/dlebee/credential-vault/core/bridge/wstest.' >/dev/null; then
		echo "check-nofakes: wstest symbols are linked into $bin" >&2
		printf '%s\n' "$nm" | grep -F 'github.com/dlebee/credential-vault/core/bridge/wstest.' >&2
		fail=1
	fi
	if printf '%s\n' "$nm" | grep -F 'github.com/dlebee/credential-vault/core/fakes/' >/dev/null; then
		echo "check-nofakes: fakes packages are linked into $bin" >&2
		printf '%s\n' "$nm" | grep -F 'github.com/dlebee/credential-vault/core/fakes/' >&2
		fail=1
	fi
	if printf '%s\n' "$nm" | grep -F 'github.com/dlebee/credential-vault/apps/macos/native/fido2/internal/virt.' >/dev/null; then
		echo "check-nofakes: the virtual security key is linked into $bin" >&2
		fail=1
	fi
	if printf '%s\n' "$nm" | grep -F 'credential-vault/core/onepassword.NewWithOp' >/dev/null; then
		echo "check-nofakes: the stand-in for 1Password's op is linked into $bin" >&2
		fail=1
	fi
	if strings "$bin" | grep -F 'Skip (test build)' >/dev/null; then
		echo "check-nofakes: the recovery-check skip (test builds only) is in $bin" >&2
		fail=1
	fi
	if strings "$bin" | grep -F 'FAKE FIDO2 KEY TEST BENCH' >/dev/null; then
		echo "check-nofakes: the fake security-key test bench is in $bin" >&2
		fail=1
	fi
	if strings "$bin" | grep -F '/__test/' >/dev/null; then
		echo "check-nofakes: $bin contains /__test/ strings" >&2
		fail=1
	fi
done

if [ "$fail" -ne 0 ]; then
	exit 1
fi
echo "check-nofakes: ok"
