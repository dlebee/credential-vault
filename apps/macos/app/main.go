//go:build darwin && cgo

package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	raiseFileLimit()
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "credential-vault: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	root, err := DefaultRoot()
	if err != nil {
		return err
	}
	// The native sealer finds its folder through CV_HOME; keep it under the
	// same root so CV_ROOT moves everything.
	if os.Getenv("CV_HOME") == "" {
		_ = os.Setenv("CV_HOME", root)
	}
	lay, err := ResolveLayout()
	if err != nil {
		return err
	}
	if lay.UI == "" {
		return fmt.Errorf("UI directory is missing (bundle Resources/ui)")
	}
	app, err := Start(root, lay)
	if err != nil {
		return err
	}
	defer app.Shutdown()

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		requestQuit()
	}()

	uiDir := lay.UI
	runAppKit(uiDir, app)
	return nil
}
