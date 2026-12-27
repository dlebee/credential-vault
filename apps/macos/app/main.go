//go:build darwin && cgo

package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/dlebee/credential-vault/apps/bootsum"
)

// pagesRefused is what the user is told when the app's own files were
// changed after it was built.
const pagesRefused = "Files inside the Credential Vault app were changed after it was built, so it has not started and no vault was opened. Another program on this Mac may have changed them. Delete the app and install it again from the official download."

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
	// The pages are read and checked before anything else starts: a
	// packaged app whose page files were changed opens no window and
	// unlocks nothing.
	pages, err := LoadPages(lay.UI)
	if err != nil {
		if errors.Is(err, bootsum.ErrPages) || errors.Is(err, bootsum.ErrNoPagePin) {
			stopNotice("Credential Vault cannot start", pagesRefused)
		}
		return fmt.Errorf("pages: %w", err)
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

	return runWails(pages, app)
}
