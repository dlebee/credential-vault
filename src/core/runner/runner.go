// Package runner is the interface to a running vault: the per-OS piece that
// boots it with its disk key and runs commands inside it. macOS implements it
// with a Virtualization.framework VM (src/macos/vm); other OSes come later.
package runner

import (
	"errors"
	"io"
	"net"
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
	// Kube opens the vault's Kubernetes proxy.
	Kube() (net.Conn, error)
	// SetAllow replaces the network allowlist of a running vault.
	SetAllow(hosts []string)
	Stop()
}

// Starter boots a vault with its 32-byte disk key.
type Starter func(spec Spec, diskKey []byte) (Vault, error)

// ErrUnsupported means this OS can't run vaults yet.
var ErrUnsupported = errors.New("vaults can't run on this operating system yet")

// Rule is one network rule a provider adds, with the reason shown to the user.
type Rule struct {
	Host   string `json:"host"`
	Reason string `json:"reason"`
	From   string `json:"from"`
}

// RulesFor lists the network rules a vault's providers add, without repeats.
func RulesFor(providers []string) []Rule {
	all := map[string][]Rule{
		"azure-cli": {
			{"login.microsoftonline.com:443", "Microsoft Entra sign-in (az login, token refresh)", "Azure CLI"},
			{"management.azure.com:443", "Azure Resource Manager (az commands)", "Azure CLI"},
			{"graph.microsoft.com:443", "Microsoft Graph (account details)", "Azure CLI"},
		},
		"kube-context": {
			{"*.azmk8s.io:443", "AKS cluster API servers, including private clusters", "Kubernetes"},
			{"login.microsoftonline.com:443", "Entra sign-in for kubelogin", "Kubernetes"},
			{"management.azure.com:443", "az aks get-credentials", "Kubernetes"},
		},
	}
	seen := map[string]bool{}
	var out []Rule
	for _, p := range providers {
		for _, r := range all[p] {
			if !seen[r.Host] {
				seen[r.Host] = true
				out = append(out, r)
			}
		}
	}
	return out
}

// AllowFor returns the hosts a vault's providers need.
func AllowFor(providers []string) []string {
	var out []string
	for _, r := range RulesFor(providers) {
		out = append(out, r.Host)
	}
	return out
}
