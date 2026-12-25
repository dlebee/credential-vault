// Command cli is the Cloudflare plugin daemon. The vault supervisor starts it
// with CV_VAULT, CV_CONTROL_SOCKET, CV_CHANNEL_SECRET_SOCKET,
// CV_CHANNEL_API_SOCKET and CV_DATA_DIR. It keeps the API token on the vault's
// disk, checks it with Cloudflare, and answers wrangler on the api channel.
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
	d, err := newDaemon(os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	return d.serve(ctx)
}
