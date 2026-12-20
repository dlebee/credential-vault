# Virtualization.framework vault hypervisor. See README.md.

ROOT := ../../..
TESTBIN := vm.test

.PHONY: test images vmtest clean

test:
	go vet ./...
	go test -race -count=1 ./...

images:
	$(MAKE) -C ../images

vmtest: images
	$(MAKE) -C $(ROOT)/plugins/hello
	go test -c -tags vmtest -o $(TESTBIN) .
	codesign -s - -f --entitlements vm.entitlements $(TESTBIN)
	./$(TESTBIN) -test.v -test.timeout 10m

clean:
	rm -f $(TESTBIN)
