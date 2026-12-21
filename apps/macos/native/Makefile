# Native macOS ports: Touch ID, Secure Enclave, AppKit prompts.
# Each package's Swift is a static library linked by cgo.
#
#   make -C apps/macos/native
#   go test -race -count=1 ./apps/macos/native/...
#
# go build without this Makefile fails with an error naming the target.

NATIVE := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
SWIFTC := swiftc -O -parse-as-library -emit-library -static

.PHONY: all biometric sealer prompt passkey fido2 clean

all: biometric sealer prompt passkey fido2

biometric: $(NATIVE)biometric/libcvbiometric.a

$(NATIVE)biometric/libcvbiometric.a: $(NATIVE)biometric/biometric.swift
	$(SWIFTC) -module-name cvbiometric -o $@ $<

sealer: $(NATIVE)sealer/libcvsealer.a

$(NATIVE)sealer/libcvsealer.a: $(NATIVE)sealer/sealer.swift
	$(SWIFTC) -module-name cvsealer -o $@ $<

prompt: $(NATIVE)prompt/libcvprompt.a

$(NATIVE)prompt/libcvprompt.a: $(NATIVE)prompt/prompt.swift
	$(SWIFTC) -module-name cvprompt -o $@ $<

passkey: $(NATIVE)passkey/libcvpasskey.a

$(NATIVE)passkey/libcvpasskey.a: $(NATIVE)passkey/passkey.swift
	$(SWIFTC) -module-name cvpasskey -o $@ $<

# libfido2, libcbor and libcrypto, static, for security-key unlock. Builds
# from pinned sources (downloads them). CV_FIDO2_FROM="<prefix> ..." copies
# prebuilt archives instead, offline.
fido2: $(NATIVE)fido2/libs/lib/libfido2.a

$(NATIVE)fido2/libs/lib/libfido2.a: $(NATIVE)../../../third_party/fido2/build.sh $(NATIVE)../../../third_party/fido2/manifest.txt
	$(NATIVE)../../../third_party/fido2/build.sh $(NATIVE)fido2/libs

clean:
	rm -f $(NATIVE)biometric/libcvbiometric.a $(NATIVE)sealer/libcvsealer.a $(NATIVE)prompt/libcvprompt.a $(NATIVE)passkey/libcvpasskey.a
	rm -rf $(NATIVE)fido2/libs
