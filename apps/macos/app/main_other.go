//go:build !darwin || !cgo

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "credential-vault: the macOS app needs darwin and cgo")
	os.Exit(1)
}

func requestQuit() {}
