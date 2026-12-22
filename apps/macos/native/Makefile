# Native macOS ports: Touch ID, Secure Enclave, AppKit prompts.
# Each package's Swift is a static library linked by cgo.
#
#   make -C apps/macos/native
#   make -C apps/macos/native ARCH=amd64   # for Intel Macs
#   go test -race -count=1 ./apps/macos/native/...
#
# go build without this Makefile fails with an error naming the target.

NATIVE := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
# The Mac to build for: arm64 (Apple silicon) or amd64 (Intel). Default: this Mac's.
ARCH ?= $(shell uname -m | sed s/x86_64/amd64/)
ifeq ($(filter $(ARCH),arm64 amd64),)
$(error ARCH must be arm64 or amd64)
endif
# macOS 14 is the oldest the app supports (Info.plist): newer calls need #available.
SWIFT_TARGET := -target $(if $(filter amd64,$(ARCH)),x86_64,arm64)-apple-macos14.0
SWIFTC := swiftc -O -parse-as-library -emit-library -static $(SWIFT_TARGET)
# Switching ARCH rebuilds every library.
STAMP := $(NATIVE).arch-$(ARCH)

.PHONY: all biometric sealer prompt passkey fido2 clean

all: biometric sealer prompt passkey fido2

$(STAMP):
	rm -f $(NATIVE).arch-*
	touch $@

biometric: $(NATIVE)biometric/libcvbiometric.a

$(NATIVE)biometric/libcvbiometric.a: $(NATIVE)biometric/biometric.swift $(STAMP)
	$(SWIFTC) -module-name cvbiometric -o $@ $<

sealer: $(NATIVE)sealer/libcvsealer.a

$(NATIVE)sealer/libcvsealer.a: $(NATIVE)sealer/sealer.swift $(STAMP)
	$(SWIFTC) -module-name cvsealer -o $@ $<

prompt: $(NATIVE)prompt/libcvprompt.a

$(NATIVE)prompt/libcvprompt.a: $(NATIVE)prompt/prompt.swift $(STAMP)
	$(SWIFTC) -module-name cvprompt -o $@ $<

passkey: $(NATIVE)passkey/libcvpasskey.a

$(NATIVE)passkey/libcvpasskey.a: $(NATIVE)passkey/passkey.swift $(STAMP)
	$(SWIFTC) -module-name cvpasskey -o $@ $<

# libfido2, libcbor and libcrypto, static, for security-key unlock. Builds
# from pinned sources (downloads them). CV_FIDO2_FROM="<prefix> ..." copies
# prebuilt archives instead, offline.
fido2: $(NATIVE)fido2/libs/lib/libfido2.a

$(NATIVE)fido2/libs/lib/libfido2.a: $(NATIVE)../../../third_party/fido2/build.sh $(NATIVE)../../../third_party/fido2/manifest.txt $(STAMP)
	ARCH=$(ARCH) $(NATIVE)../../../third_party/fido2/build.sh $(NATIVE)fido2/libs

clean:
	rm -f $(NATIVE).arch-*
	rm -f $(NATIVE)biometric/libcvbiometric.a $(NATIVE)sealer/libcvsealer.a $(NATIVE)prompt/libcvprompt.a $(NATIVE)passkey/libcvpasskey.a
	rm -rf $(NATIVE)fido2/libs
