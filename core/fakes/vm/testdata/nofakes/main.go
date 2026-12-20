// Sample for scripts/check-nofakes.sh. Built without the fakes tag.
// The check fails if go tool nm finds the fake vm package here.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/dlebee/credential-vault/core/ports/vm"
)

func main() {
	os.Exit(run(os.Args))
}

func run(args []string) int {
	spec := vm.Spec{
		Vault:    "sample",
		MemoryMB: 1024,
		CPUs:     2,
		DiskPath: "disk.img",
		DiskKey:  []byte("0123456789abcdef0123456789abcdef"),
	}
	if len(args) > 1 && args[1] == "bad" {
		spec.DiskKey = nil
	}
	if err := spec.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, vm.ErrEmptyDiskKey) {
			return 2
		}
		return 1
	}
	fmt.Println(vm.Running.String(), spec.Vault, vm.KeyPort, vm.EgressPort, vm.StopGrace, vm.MaxDiskKey)
	return 0
}
