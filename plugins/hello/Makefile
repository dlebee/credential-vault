# Build a Hello release folder. Development only; never shipped.
#
#   make          writes dist/
#   make clean    removes dist/
#
# Every compile uses -trimpath and -buildvcs=false so the bytes do not
# depend on the checkout path or on git metadata.

DIST ?= dist
DISTDIR := $(abspath $(DIST))
GO ?= go
GOFLAGS_BUILD := -trimpath -buildvcs=false -ldflags=-buildid=

.PHONY: all dist clean test

all: dist

dist:
	rm -rf "$(DISTDIR)"
	mkdir -p "$(DISTDIR)"
	cd wasm && GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 $(GO) build $(GOFLAGS_BUILD) -buildmode=c-shared -o "$(DISTDIR)/plugin.wasm" .
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build $(GOFLAGS_BUILD) -o "$(DISTDIR)/hellod-linux-arm64" ./hellod
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build $(GOFLAGS_BUILD) -o "$(DISTDIR)/hellod-linux-amd64" ./hellod
	@wasm=$$(shasum -a 256 "$(DISTDIR)/plugin.wasm" | awk '{print $$1}'); \
	arm=$$(shasum -a 256 "$(DISTDIR)/hellod-linux-arm64" | awk '{print $$1}'); \
	amd=$$(shasum -a 256 "$(DISTDIR)/hellod-linux-amd64" | awk '{print $$1}'); \
	sed -e "s|plugin.wasm: \"sha256:…\"|plugin.wasm: \"sha256:$$wasm\"|" \
	    -e "s|hellod-linux-arm64: \"sha256:…\"|hellod-linux-arm64: \"sha256:$$arm\"|" \
	    -e "s|hellod-linux-amd64: \"sha256:…\"|hellod-linux-amd64: \"sha256:$$amd\"|" \
	    cvplugin.yaml > "$(DISTDIR)/cvplugin.yaml"
	cd "$(DISTDIR)" && shasum -a 256 cvplugin.yaml plugin.wasm hellod-linux-arm64 hellod-linux-amd64 > SHA256SUMS

clean:
	rm -rf "$(DISTDIR)"

test:
	$(GO) test -race ./...
