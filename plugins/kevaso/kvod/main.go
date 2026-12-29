// Command kvod is the Kevaso plugin daemon. The vault supervisor starts it
// with CV_VAULT, CV_CONTROL_SOCKET, CV_CHANNEL_KVO_SOCKET,
// CV_CHANNEL_SECRET_SOCKET and CV_DATA_DIR. It signs in to Kevaso clusters
// with invite codes, keeps the sign-ins on the vault's disk, and answers kvo
// on the kvo channel.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "kvod: %v\n", err)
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
	err = d.serve(ctx)
	// A renewed sign-in whose answer is not saved is lost: the old one no
	// longer works.
	d.finish(5 * time.Second)
	return err
}
