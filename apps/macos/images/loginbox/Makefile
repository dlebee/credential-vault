# The throwaway login box image. See README.md.
#   make            build out/ (needs apps/macos/images built first)
#   make install ROOT=<app data root>   copy it to ROOT/loginbox

.PHONY: all image install clean

all: image

image:
	./build.sh

install: image
	@test -n "$(ROOT)" || { echo "set ROOT to the app's data root" >&2; exit 1; }
	mkdir -p "$(ROOT)/loginbox"
	cp -c out/Image out/initramfs.gz out/disk.img out/SHA256SUMS "$(ROOT)/loginbox/" 2>/dev/null || \
	  cp out/Image out/initramfs.gz out/disk.img out/SHA256SUMS "$(ROOT)/loginbox/"

clean:
	rm -rf out .work
