#!/bin/sh
# Inspect signed binaries with codesign. Does not run the binaries.
# Fail if keychain-access-groups is present: that entitlement needs a
# provisioning profile, and an ad hoc signature with it is killed at launch.
set -eu

if [ "$#" -lt 1 ]; then
	echo "usage: check-entitlements.sh <binary> [binary...]" >&2
	exit 2
fi

fail=0
for bin in "$@"; do
	if [ ! -e "$bin" ]; then
		echo "check-entitlements: missing $bin" >&2
		exit 1
	fi
	ents=$(codesign -d --entitlements - "$bin" 2>/dev/null || true)
	if printf '%s\n' "$ents" | grep -F 'keychain-access-groups' >/dev/null; then
		echo "check-entitlements: $bin has keychain-access-groups" >&2
		printf '%s\n' "$ents" >&2
		fail=1
	fi
done

if [ "$fail" -ne 0 ]; then
	exit 1
fi
echo "check-entitlements: ok"
