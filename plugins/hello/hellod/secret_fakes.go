//go:build fakes

package main

import (
	"os"
	"strings"
)

// writeTestSecret appends received askSecret bytes to the file named by
// CV_HELLO_TEST_SECRET_OUT. The variable is set only by tests. plugin.wasm
// cannot read the file.
func writeTestSecret(body []byte) {
	path := strings.TrimSpace(os.Getenv("CV_HELLO_TEST_SECRET_OUT"))
	if path == "" || strings.ContainsAny(path, "\x00\r\n") {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(body)
}
