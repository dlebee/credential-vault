.PHONY: build test clean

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
