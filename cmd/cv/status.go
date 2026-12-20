package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/dlebee/credential-vault/core/appsock"
)

func runStatus(args []string, out, errw io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintln(errw, "usage: cv status")
		return 2
	}
	sock, err := sockPath()
	if err != nil {
		fmt.Fprintln(errw, "cv status:", err)
		return 1
	}
	c, err := appsock.Dial(sock)
	if err != nil {
		fmt.Fprintln(errw, "cv status:", appNotRunning)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := c.Status(ctx)
	if err != nil {
		fmt.Fprintln(errw, "cv status:", appNotRunning)
		return 1
	}
	enc := json.NewEncoder(out)
	if err := enc.Encode(st); err != nil {
		fmt.Fprintln(errw, "cv status:", err)
		return 1
	}
	return 0
}
