// Package runner is the interface to a running vault: the per-OS piece that
// boots it with its disk key and runs commands inside it. macOS implements it
// with a Virtualization.framework VM (src/macos/vm); other OSes come later.
package runner

import (
	"errors"
	"io"
	"time"
)

// Egress is one network connection the vault tried to make.
type Egress struct {
	Target   string
	Allowed  bool
	Sent     int64
	Received int64
	Duration time.Duration
	Err      string
}

// Spec describes the vault to boot.
type Spec struct {
	Name     string
	DataDisk string
	Allow    []string // host:port the vault may reach
	OnEgress func(Egress)
	// OnCommand is called with each command run in a vault shell.
	OnCommand func(string)
}

// Vault is a running vault.
type Vault interface {
	Run(argv []string, timeout time.Duration, onLine func(string)) (int, error)
	// Shell opens the vault's shell service (framed protocol, see guest agent).
	Shell() (io.ReadWriteCloser, error)
	Stop()
}

// Starter boots a vault with its 32-byte disk key.
type Starter func(spec Spec, diskKey []byte) (Vault, error)

// ErrUnsupported means this OS can't run vaults yet.
var ErrUnsupported = errors.New("vaults can't run on this operating system yet")

// AllowFor returns the hosts a vault's providers need.
func AllowFor(providers []string) []string {
	var out []string
	for _, p := range providers {
		switch p {
		case "azure-cli", "kube-context":
			out = append(out, "login.microsoftonline.com:443", "management.azure.com:443", "graph.microsoft.com:443")
		}
	}
	return out
}
