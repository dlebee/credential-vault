// Command cli is the GitHub CLI plugin daemon. The vault supervisor starts
// it with CV_VAULT, CV_CONTROL_SOCKET, and CV_GH_TOKEN_SOCKET. It runs gh,
// keeps the GitHub token in the vault, answers JSON-RPC on the control
// socket, and serves token only on the in-vault token socket.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "cli: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := configFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	return serve(ctx, cfg)
}
