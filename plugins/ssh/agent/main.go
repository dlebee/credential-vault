// Command agent is the SSH plugin daemon. The vault supervisor starts it with
// CV_VAULT, CV_CONTROL_SOCKET, CV_CHANNEL_AGENT_SOCKET,
// CV_CHANNEL_SECRET_SOCKET and CV_DATA_DIR. It keeps SSH private keys on the
// vault's disk and signs logins with them for the computer's own ssh.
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
		fmt.Fprintf(os.Stderr, "agent: %v\n", err)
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
	if ctx.Err() != nil {
		d.mac.ended()
	}
	return err
}
