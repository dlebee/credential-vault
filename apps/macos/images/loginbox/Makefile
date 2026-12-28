# The throwaway login box image. See README.md.
#   make                          build out/<ARCH>/ (ARCH: arm64 or amd64, default this Mac's)
#   make install ROOT=<app data root>   copy it to ROOT/loginbox

ARCH ?= $(shell uname -m | sed s/x86_64/amd64/)

.PHONY: all image install clean

all: image

image:
	ARCH=$(ARCH) ./build.sh

install: image
	@test -n "$(ROOT)" || { echo "set ROOT to the app's data root" >&2; exit 1; }
	mkdir -p "$(ROOT)/loginbox"
	cp -c out/$(ARCH)/Image out/$(ARCH)/initramfs.gz out/$(ARCH)/disk.img out/$(ARCH)/SHA256SUMS "$(ROOT)/loginbox/" 2>/dev/null || \
	  cp out/$(ARCH)/Image out/$(ARCH)/initramfs.gz out/$(ARCH)/disk.img out/$(ARCH)/SHA256SUMS "$(ROOT)/loginbox/"
	cp VERSION "$(ROOT)/loginbox/VERSION"

clean:
	rm -rf out .work
