// Package runner is the interface to a running vault: the per-OS piece that
// boots it with its disk key and runs commands inside it. macOS implements it
// with a Virtualization.framework VM (src/macos/vm); other OSes come later.
package runner

import (
	"errors"
	"io"
	"net"
	"strings"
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
	MemoryMB int // 0 = default
	CPUs     int // 0 = default
	// OnCommand is called with each command run in a vault shell.
	OnCommand func(string)
}

// Vault is a running vault.
type Vault interface {
	Run(argv []string, timeout time.Duration, onLine func(string)) (int, error)
	// Shell opens the vault's shell service (framed protocol, see guest agent).
	Shell() (io.ReadWriteCloser, error)
	// SSHAgent opens the vault's ssh-agent (list and sign only).
	SSHAgent() (net.Conn, error)
	// Admin sends one request to the vault's admin service: "keygen <name>",
	// "pubkeys", or "kube-import\n<base64 kubeconfig>".
	Admin(op string) (string, error)
	// AdminStream sends one admin request followed by a body of known
	// length (a plugin install: a JSON header line, then the files), and
	// returns the answer. timeout bounds the whole exchange.
	AdminStream(op string, body io.Reader, timeout time.Duration) (string, error)
	// Kube opens the vault's Kubernetes proxy.
	Kube() (net.Conn, error)
	// GitHTTP opens the vault's git smart-HTTP proxy (one HTTP/1.1 connection).
	GitHTTP() (net.Conn, error)
	// Exec opens the vault's exec service: one plugin CLI (gh) run for the
	// Mac, streamed (framed protocol, see the guest agent's exec.go).
	Exec() (net.Conn, error)
	// Acquire reserves a connection slot (false: too many at once).
	Acquire() (release func(), ok bool)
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
		"digitalocean": {
			{"api.digitalocean.com:443", "DigitalOcean API (doctl, and kube tokens for DOKS)", "DigitalOcean"},
			{"cloud.digitalocean.com:443", "DigitalOcean token check (doctl auth init)", "DigitalOcean"},
		},
		"linode": {
			{"api.linode.com:443", "Linode API (linode-cli, and LKE kubeconfigs)", "Linode"},
		},
		"github-cli": {
			{"github.com:443", "GitHub sign-in (device code) and git over HTTPS", "GitHub CLI"},
			{"api.github.com:443", "GitHub API for gh commands", "GitHub CLI"},
		},
		// kube-context adds no fixed rules: each cluster's API server comes
		// from the vault's kubeconfig and is approved with Touch ID. AKS
		// sign-in (kubelogin) uses the Azure CLI plugin's rules.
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

// Match reports whether host:port target matches rule. In the host part,
// "*.example.com" matches exactly one extra label (a.example.com) and
// "**.example.com" any number (a.b.example.com); "host:*" matches any port.
func Match(rule, target string) bool {
	rh, rp, ok1 := strings.Cut(strings.ToLower(rule), ":")
	th, tp, ok2 := strings.Cut(strings.ToLower(target), ":")
	if !ok1 || !ok2 || (rp != "*" && rp != tp) {
		return false
	}
	switch {
	case strings.HasPrefix(rh, "**."):
		return strings.HasSuffix(th, rh[2:]) && len(th) > len(rh)-2
	case strings.HasPrefix(rh, "*."):
		rest, ok := strings.CutSuffix(th, rh[1:])
		return ok && rest != "" && !strings.Contains(rest, ".")
	default:
		return rh == th
	}
}
