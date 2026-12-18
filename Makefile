.PHONY: build test clean vmtest e2etest

LIB := src/macos/enclave/libcvenclave.a

build: bin/cv

$(LIB): src/macos/enclave/enclave.swift
	swiftc -O -parse-as-library -emit-library -static -module-name cvenclave -o $@ $<

bin/cv: $(LIB) $(shell find src -name '*.go')
	@mkdir -p bin
	go build -o $@ ./src/cmd/cv

test: $(LIB)
	go vet ./...
	go test ./...

clean:
	rm -rf bin $(LIB)

# Boots real vault VMs; needs build/images (scripts/build-images.sh).
vmtest:
	go test -c -tags integration -o build/vm.test ./src/macos/vm
	codesign -s - -f --entitlements src/macos/vm/vm.entitlements build/vm.test
	cd src/macos/vm && ../../../build/vm.test -test.v -test.timeout 10m

e2etest:
	go test -c -tags integration -o build/engine.test ./src/cmd/cv
	codesign -s - -f --entitlements src/macos/vm/vm.entitlements build/engine.test
	cd src/cmd/cv && ../../../build/engine.test -test.v -test.run "RealVault|InRealVault" -test.timeout 20m
