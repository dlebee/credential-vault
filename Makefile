.PHONY: build test clean vmtest e2etest images ui ui-test live-test vm-plugins-test

LIB := src/macos/enclave/libcvenclave.a

build: bin/cv

$(LIB): src/macos/enclave/enclave.swift
	swiftc -O -parse-as-library -emit-library -static -module-name cvenclave -o $@ $<

# Embedded files (//go:embed) count too: a new pin must rebuild cv.
bin/cv: $(LIB) $(shell find src -name '*.go' -o -path 'src/cmd/cv/manifest/*.json' -o -name 'mcpb-icon.png' -o -name 'english.txt')
	@mkdir -p bin
	go build -o $@ ./src/cmd/cv

test: $(LIB)
	go vet ./...
	go test ./...

clean:
	rm -rf bin $(LIB)

# The kernel and initramfs every vault boots from (no base image, no Docker).
images:
	./scripts/build-images.sh

# Boots real vault VMs; needs build/images (make images).
vmtest:
	go test -c -tags integration -o build/vm.test ./src/macos/vm
	codesign -s - -f --entitlements src/macos/vm/vm.entitlements build/vm.test
	cd src/macos/vm && ../../../build/vm.test -test.v -test.timeout 10m

e2etest:
	go test -c -tags integration -o build/engine.test ./src/cmd/cv
	codesign -s - -f --entitlements src/macos/vm/vm.entitlements build/engine.test
	cd src/cmd/cv && ../../../build/engine.test -test.v -test.run "RealVault|InRealVault" -test.timeout 20m

ui:
	@if [ ! -d ui/node_modules ] || [ ui/package-lock.json -nt ui/node_modules ]; then \
		cd ui && npm ci; \
	fi
	@need_build=0; \
	if [ ! -f ui/dist/app.js ] || [ ! -f ui/dist/index.html ]; then \
		need_build=1; \
	elif [ -n "$$(find ui/src ui/index.html -type f -newer ui/dist/app.js 2>/dev/null)" ]; then \
		need_build=1; \
	fi; \
	if [ $$need_build -eq 1 ]; then \
		cd ui && npm run build; \
	fi

ui-test: ui
	go vet -tags fakes ./cmd/cv-uitest/
	go test -race -count=1 -tags fakes ./cmd/cv-uitest/...
	@tag="cv-uitest-$$(date +%s)-$$$$"; \
	echo "ui-test tag $$tag"; \
	CV_UITEST_TAG="$$tag" sh -c 'cd ui/e2e && npm ci && npx playwright install chromium webkit && npx playwright test'; \
	status=$$?; \
	leftover=$$(pgrep -f -- "-tag $$tag" || true); \
	if [ -n "$$leftover" ]; then \
		echo "cv-uitest leftover processes for this run:"; \
		pgrep -fl -- "-tag $$tag" || true; \
		exit 1; \
	fi; \
	exit $$status

# Real sites, no VM. Opt-in; never part of make test.
# Cold cache about 15-25 minutes; warm cache a few minutes.
live-test:
	go test -tags live -count=1 -timeout 45m ./itest/live/...

# Real VM, real sites, fake Touch ID. Opt-in; never part of make test.
# Cold run about 20-40 minutes; warm images and dists about 10-15 minutes.
# Headless. Does not start, quit, or signal a running Credential Vault app.
VM_PLUGIN_TAGS := vmtest fakes
ifneq ($(wildcard core/toolcheck/*.go),)
VM_PLUGIN_TAGS := vmtest fakes toolcheck
endif

vm-plugins-test:
	$(MAKE) -C apps/macos/images
	$(MAKE) -C plugins/kubernetes dist
	$(MAKE) -C plugins/azure-cli dist
	$(MAKE) -C plugins/github-cli dist
	$(MAKE) -C plugins/git dist
	$(MAKE) -C plugins/digitalocean dist
	$(MAKE) -C plugins/linode dist
	$(MAKE) -C plugins/wrangler dist
	$(MAKE) -C plugins/ssh dist
	$(MAKE) -C plugins/kevaso dist
	$(MAKE) -C plugins/kevaso-admin dist
	go test -c -tags "$(VM_PLUGIN_TAGS)" -o itest/vm/vm-plugins.test ./itest/vm
	codesign -s - -f --entitlements apps/macos/vz/vm.entitlements itest/vm/vm-plugins.test
	./itest/vm/vm-plugins.test -test.v -test.timeout 60m
