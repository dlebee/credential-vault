#!/bin/sh
# Build a sample that uses the biometric port, without the fakes tag, and
# prove the fake package is not linked into that binary.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mod_root=$script_dir
while [ ! -f "$mod_root/go.mod" ]; do
	parent=$(dirname "$mod_root")
	if [ "$parent" = "$mod_root" ]; then
		echo "check-nofakes: go.mod not found above $script_dir" >&2
		exit 1
	fi
	mod_root=$parent
done

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

cd "$mod_root"

# Empty GOFLAGS so a surrounding -tags fakes cannot leak into this build.
# GOTOOLCHAIN=auto uses the module's Go 1.26 toolchain from the cache.
files=$(GOFLAGS= GOTOOLCHAIN=auto go list -tags= -f '{{join .GoFiles " "}}' ./core/fakes/biometric)
if [ -n "$files" ]; then
	echo "check-nofakes: fake sources are compiled without -tags fakes: $files" >&2
	exit 1
fi

tagged=$(GOFLAGS= GOTOOLCHAIN=auto go list -tags=fakes -f '{{join .GoFiles " "}}' ./core/fakes/biometric)
case "$tagged" in
*approver.go*)
	;;
*)
	echo "check-nofakes: -tags fakes did not select the fake sources (got: $tagged)" >&2
	exit 1
	;;
esac

if build_err=$(GOFLAGS= GOTOOLCHAIN=auto go build -tags= -o "$out/fake.a" ./core/fakes/biometric 2>&1); then
	echo "check-nofakes: fake package builds without -tags fakes" >&2
	exit 1
fi
case "$build_err" in
*"build constraints exclude all Go files"*|*"no Go files"*|*"no non-test Go files"*)
	;;
*)
	echo "check-nofakes: unexpected error building the fake package:" >&2
	echo "$build_err" >&2
	exit 1
	;;
esac

GOFLAGS= GOTOOLCHAIN=auto GOPROXY=off go build -tags= -o "$out/sample" ./core/fakes/biometric/testdata/nofakes

nm=$(go tool nm "$out/sample")

# The port must be present, or an empty nm listing would hide a linked fake.
# The trailing dot keeps the sample's own path (.../biometric/testdata/...)
# from matching the fake package path (.../biometric.Symbol).
if ! printf '%s\n' "$nm" | grep -F 'github.com/dlebee/credential-vault/core/ports/biometric.' >/dev/null; then
	echo "check-nofakes: sample is missing biometric port symbols" >&2
	exit 1
fi
if printf '%s\n' "$nm" | grep -F 'github.com/dlebee/credential-vault/core/fakes/biometric.' >/dev/null; then
	echo "check-nofakes: fake biometric symbols are linked into a binary built without -tags fakes" >&2
	printf '%s\n' "$nm" | grep -F 'github.com/dlebee/credential-vault/core/fakes/biometric.' >&2
	exit 1
fi

echo "check-nofakes: ok"
