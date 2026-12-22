#!/bin/sh
# Build a sample that uses core/bridge, without the fakes tag, and prove
# the wstest package is not linked into that binary.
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

if files=$(GOFLAGS= GOTOOLCHAIN=auto go list -tags= -f '{{join .GoFiles " "}}' ./core/bridge/wstest 2>/dev/null); then
	if [ -n "$files" ]; then
		echo "check-nofakes: wstest sources are compiled without -tags fakes: $files" >&2
		exit 1
	fi
fi

tagged=$(GOFLAGS= GOTOOLCHAIN=auto go list -tags=fakes -f '{{join .GoFiles " "}}' ./core/bridge/wstest)
case "$tagged" in
*server.go*)
	;;
*)
	echo "check-nofakes: -tags fakes did not select the wstest sources (got: $tagged)" >&2
	exit 1
	;;
esac

if build_err=$(GOFLAGS= GOTOOLCHAIN=auto go build -tags= -o "$out/wstest.a" ./core/bridge/wstest 2>&1); then
	echo "check-nofakes: wstest package builds without -tags fakes" >&2
	exit 1
fi
case "$build_err" in
*"build constraints exclude all Go files"*|*"no Go files"*|*"no non-test Go files"*)
	;;
*)
	echo "check-nofakes: unexpected error building wstest:" >&2
	echo "$build_err" >&2
	exit 1
	;;
esac

GOFLAGS= GOTOOLCHAIN=auto GOPROXY=off go build -buildvcs=false -tags= -o "$out/sample" ./core/bridge/wstest/testdata/nofakes

nm=$(go tool nm "$out/sample")

if ! printf '%s\n' "$nm" | grep -F 'github.com/dlebee/credential-vault/core/bridge.' >/dev/null; then
	echo "check-nofakes: sample is missing bridge symbols" >&2
	exit 1
fi
if printf '%s\n' "$nm" | grep -F 'github.com/dlebee/credential-vault/core/bridge/wstest.' >/dev/null; then
	echo "check-nofakes: wstest symbols are linked into a binary built without -tags fakes" >&2
	printf '%s\n' "$nm" | grep -F 'github.com/dlebee/credential-vault/core/bridge/wstest.' >&2
	exit 1
fi

echo "check-nofakes: ok"
