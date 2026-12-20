// Command cli is the DigitalOcean plugin daemon. The vault supervisor
// starts it with CV_VAULT, CV_CONTROL_SOCKET, CV_CHANNEL_SECRET_SOCKET,
// and CV_DATA_DIR. It runs doctl inside the vault and never writes an
// API token to a log.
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
