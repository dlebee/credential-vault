//go:build fakes

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/dlebee/credential-vault/core/wasmhost"
)

const shutdownWait = 2 * time.Second

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "cv-uitest: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if err := useCompilationCache(); err != nil {
		return err
	}
	fs := flag.NewFlagSet("cv-uitest", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	uiDir := fs.String("ui", "", "directory of UI files to serve")
	seed := fs.String("seed", "empty", "starting state: empty, setup-done, two-vaults, all-plugins, recovery")
	addr := fs.String("addr", "127.0.0.1:0", "listen address; must be 127.0.0.1:0")
	plugins := fs.String("plugins", "", "plugins directory (default: <repo>/plugins)")
	seedTo := fs.String("seed-to", "", "seed into this directory and exit")
	from := fs.String("from", "", "start from a snapshot directory copied into a fresh temp root")
	_ = fs.String("tag", "", "optional process tag so a test run can find this server")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *seedTo != "" {
		if *from != "" {
			return fmt.Errorf("-seed-to and -from cannot be used together")
		}
		if !validSeed(*seed) {
			return fmt.Errorf("unknown seed %q", *seed)
		}
		return seedSnapshot(*seed, *plugins, *seedTo)
	}
	if *uiDir == "" {
		return fmt.Errorf("-ui is required")
	}
	if *addr != "127.0.0.1:0" {
		return fmt.Errorf("-addr must be 127.0.0.1:0")
	}
	if !validSeed(*seed) {
		return fmt.Errorf("unknown seed %q", *seed)
	}

	var h *harness
	var err error
	if *from != "" {
		h, err = startHarnessFrom(*uiDir, *seed, *plugins, *from)
	} else {
		h, err = startHarness(*uiDir, *seed, *plugins)
	}
	if err != nil {
		return err
	}
	front, err := startFront(h)
	if err != nil {
		_ = h.Close()
		return err
	}

	fmt.Printf("CV_UITEST_URL=%s\n", front.URL())
	_ = os.Stdout.Sync()

	waitForStop()
	shutdown(front, h)
	return nil
}

// useCompilationCache points wazero at a per-run directory. Playwright
// and the Go tests set CV_UITEST_WAZERO_CACHE to a directory under that
// run's temp dir. A lone process falls back to os.UserCacheDir()/cv-uitest.
func useCompilationCache() error {
	dir := os.Getenv("CV_UITEST_WAZERO_CACHE")
	if dir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return fmt.Errorf("cv-uitest: user cache dir: %w", err)
		}
		dir = filepath.Join(base, "cv-uitest", "wazero")
	}
	if err := wasmhost.UseCompilationCacheDir(dir); err != nil {
		return fmt.Errorf("cv-uitest: compilation cache: %w", err)
	}
	return nil
}

// waitForStop blocks until SIGINT, SIGTERM, or stdin EOF.
func waitForStop() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)

	stdinDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		close(stdinDone)
	}()

	select {
	case <-sig:
	case <-stdinDone:
	}
}

// shutdown closes the wstest server, the bridge, and the engine. If that
// takes longer than shutdownWait, the process exits anyway.
func shutdown(front *front, h *harness) {
	done := make(chan struct{})
	var once sync.Once
	go func() {
		if front != nil {
			_ = front.Close()
		}
		if h != nil {
			_ = h.Close()
		}
		once.Do(func() { close(done) })
	}()
	select {
	case <-done:
	case <-time.After(shutdownWait):
		os.Exit(0)
	}
}
