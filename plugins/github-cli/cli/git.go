package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// The git integration (cv/git). Git's proxy asks which hosts this plugin
// signs in to, then for a host's credential when git on the Mac clones or
// fetches. Both answers go through the supervisor, daemon to daemon; the
// token never reaches plugin.wasm, the app, or the audit log.
const (
	callGitHosts      = "cv/git/v1/git-hosts"
	callGitCredential = "cv/git/v1/git-credential"
)

type gitHostsAnswer struct {
	SignedIn bool     `json:"signedIn"`
	Account  string   `json:"account,omitempty"`
	Hosts    []string `json:"hosts"`
}

type gitCredentialAnswer struct {
	Username string `json:"username"`
	Token    string `json:"token"`
	Scheme   string `json:"scheme"`
}

// gitHosts lists the hosts gh has an account on; github.com's active
// login names the account.
func (d *daemon) gitHosts(ctx context.Context) gitHostsAnswer {
	out := gitHostsAnswer{Hosts: []string{}}
	accounts, err := listAccounts(ctx, d.cfg)
	if err != nil {
		return out
	}
	seen := map[string]bool{}
	for _, a := range accounts {
		h := strings.ToLower(strings.TrimSpace(a.Host))
		if h == "" {
			h = defaultHost
		}
		if !seen[h] {
			seen[h] = true
			out.Hosts = append(out.Hosts, h)
		}
		if a.Active && (out.Account == "" || h == defaultHost) {
			out.Account = a.Login
		}
	}
	sort.Strings(out.Hosts)
	out.SignedIn = len(out.Hosts) > 0
	if !out.SignedIn {
		// Signed out, gh still serves github.com once you sign in: Git
		// routes it here and says "GitHub CLI is not signed in".
		out.Hosts = []string{defaultHost}
	}
	return out
}

// gitCredential gives the active account's token for host, only for a
// host gh is signed in to.
func (d *daemon) gitCredential(ctx context.Context, host string) (gitCredentialAnswer, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	served := false
	hosts := d.gitHosts(ctx)
	if !hosts.SignedIn {
		return gitCredentialAnswer{}, fmt.Errorf("GitHub CLI is not signed in")
	}
	for _, h := range hosts.Hosts {
		if h == host {
			served = true
		}
	}
	if !served {
		return gitCredentialAnswer{}, fmt.Errorf("GitHub CLI is not signed in to %s", host)
	}
	tok, err := readToken(ctx, d.cfg, host)
	if err != nil {
		return gitCredentialAnswer{}, err
	}
	return gitCredentialAnswer{Username: "x-access-token", Token: tok, Scheme: "basic"}, nil
}
