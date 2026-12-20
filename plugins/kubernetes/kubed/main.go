// Command kubed is the Kubernetes plugin daemon. The vault supervisor
// starts it with CV_VAULT, CV_CONTROL_SOCKET, CV_CHANNEL_KUBECTL_SOCKET,
// and CV_DATA_DIR. It keeps cluster credentials in the vault and
// reverse-proxies the kubectl channel to each cluster API.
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
		fmt.Fprintf(os.Stderr, "kubed: %v\n", err)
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
