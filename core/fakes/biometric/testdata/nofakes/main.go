// Sample for scripts/check-nofakes.sh. Built without the fakes tag.
// The check fails if go tool nm finds the fake biometric package here.
package main

import (
	"fmt"
	"os"

	"github.com/dlebee/credential-vault/core/ports/biometric"
)

func main() {
	os.Exit(run(os.Args))
}

func run(args []string) int {
	reason := "check that fakes are not linked"
	if len(args) > 1 {
		reason = args[1]
	}
	req := biometric.Request{Vault: "sample", Reason: reason}
	if err := req.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var outcome biometric.Result = biometric.Cancelled
	fmt.Println(outcome.String(), biometric.MaxReasonLen, req.Vault)
	return 0
}
