.PHONY: build test clean

build: bin/cv bin/cv-enclave

bin/cv-enclave: src/macos/enclave/cv-enclave.swift
	@mkdir -p bin
	swiftc -O -o $@ $<

bin/cv: $(shell find src -name '*.go')
	@mkdir -p bin
	go build -o $@ ./src/cmd/cv

test:
	go vet ./...
	go test ./...

clean:
	rm -rf bin
