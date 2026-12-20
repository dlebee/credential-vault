# Build a Git plugin release folder.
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
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build $(GOFLAGS_BUILD) -o "$(DISTDIR)/proxy-linux-arm64" ./proxy
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build $(GOFLAGS_BUILD) -o "$(DISTDIR)/proxy-linux-amd64" ./proxy
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build $(GOFLAGS_BUILD) -o "$(DISTDIR)/agent-linux-arm64" ./agent
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build $(GOFLAGS_BUILD) -o "$(DISTDIR)/agent-linux-amd64" ./agent
	@wasm=$$(shasum -a 256 "$(DISTDIR)/plugin.wasm" | awk '{print $$1}'); \
	parm=$$(shasum -a 256 "$(DISTDIR)/proxy-linux-arm64" | awk '{print $$1}'); \
	pamd=$$(shasum -a 256 "$(DISTDIR)/proxy-linux-amd64" | awk '{print $$1}'); \
	aarm=$$(shasum -a 256 "$(DISTDIR)/agent-linux-arm64" | awk '{print $$1}'); \
	aamd=$$(shasum -a 256 "$(DISTDIR)/agent-linux-amd64" | awk '{print $$1}'); \
	sed -e "s|plugin.wasm: \"sha256:…\"|plugin.wasm: \"sha256:$$wasm\"|" \
	    -e "s|proxy-linux-arm64: \"sha256:…\"|proxy-linux-arm64: \"sha256:$$parm\"|" \
	    -e "s|proxy-linux-amd64: \"sha256:…\"|proxy-linux-amd64: \"sha256:$$pamd\"|" \
	    -e "s|agent-linux-arm64: \"sha256:…\"|agent-linux-arm64: \"sha256:$$aarm\"|" \
	    -e "s|agent-linux-amd64: \"sha256:…\"|agent-linux-amd64: \"sha256:$$aamd\"|" \
	    cvplugin.yaml > "$(DISTDIR)/cvplugin.yaml"
	cd "$(DISTDIR)" && shasum -a 256 cvplugin.yaml plugin.wasm proxy-linux-arm64 proxy-linux-amd64 agent-linux-arm64 agent-linux-amd64 > SHA256SUMS

clean:
	rm -rf "$(DISTDIR)"

test:
	$(GO) test -race ./...
