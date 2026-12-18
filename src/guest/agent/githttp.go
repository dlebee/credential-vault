//go:build linux

package main

// Git over HTTPS (lab e13): the proxy in src/core/gitproxy on vsock 1029.
// The engine sends the hosts (admin "git-https"); they're kept in
// /root/.cv/git/https.json. The token is read inside the vault at request
// time, so a refreshed sign-in is picked up at once, and it never leaves:
//
//	"gh"     `gh auth token --hostname <host>` (GitHub CLI's sign-in in this vault)
//	"az"     an Entra token for Azure DevOps from the Azure CLI's sign-in in
//	         this vault (az account get-access-token), sent as Bearer
//	"vault"  /root/.cv/git/tokens/<entry key> (github, gitlab, bitbucket,
//	         azure-devops, or the custom pattern with * as _), saved in the
//	         vault's Shell with cv-git-token <key>
//
// The proxy is agent code: it runs with no runtime installed, trusting the
// initramfs's own CA roots (/etc/ssl/certs/ca-certificates.crt).
//
// Extra CA roots for a host (tests, private servers) can go in
// /root/.cv/git/ca.pem.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/src/core/gitproxy"
	"golang.org/x/sys/unix"
)

const (
	gitHTTPPort  = 1029
	gitConfDir   = "/root/.cv/git"
	gitHostsFile = gitConfDir + "/https.json"
)

var (
	gitHostRE     = regexp.MustCompile(`^(\*\*?\.)?[a-z0-9]([a-z0-9.-]{0,252})(:[0-9]{1,5})?$`)
	gitTokenKeyRE = regexp.MustCompile(`^[a-z0-9_][a-z0-9._-]{0,252}$`)
)

const gitTokenHelper = `#!/bin/sh
# Saves a git HTTPS token for a host on the vault's encrypted disk.
# It's typed at a hidden prompt and never shown or sent to the Mac.
set -eu
# <key>: the git host entry, as the app's Git tab shows it (github, gitlab,
# bitbucket, azure-devops, or a custom host with * written as _).
h=${1:-github}
case $h in ''|*[!a-z0-9._-]*) echo "usage: cv-git-token <key>  (shown in the app's Git tab)" >&2; exit 2 ;; esac
mkdir -p /root/.cv/git/tokens
chmod 700 /root/.cv/git /root/.cv/git/tokens
printf 'Token for %s (hidden): ' "$h"
stty -echo 2>/dev/null || true
IFS= read -r t || true
stty echo 2>/dev/null || true
echo
[ -n "$t" ] || { echo "nothing saved" >&2; exit 1; }
umask 077
printf '%s' "$t" > "/root/.cv/git/tokens/$h"
sync
echo "saved: git HTTPS to $h through this vault now uses it"
`

func startGitHTTP() {
	os.MkdirAll("/run/cv/bin", 0o755)
	os.WriteFile("/run/cv/bin/cv-git-token", []byte(gitTokenHelper), 0o755)
	ln, err := listenVsock(gitHTTPPort)
	if err != nil {
		say("git-http proxy: %v", err)
		return
	}
	p := &gitproxy.Proxy{Hosts: loadGitHosts, Token: gitToken, Transport: gitTransport(), Audit: audit}
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 30 * time.Second}
	go srv.Serve(ln)
}

func loadGitHosts() (map[string]gitproxy.Host, error) {
	b, err := os.ReadFile(gitHostsFile)
	if err != nil {
		return nil, errors.New("git over HTTPS isn't set up in this vault")
	}
	m := map[string]gitproxy.Host{}
	return m, json.Unmarshal(b, &m)
}

// setGitHosts saves the hosts the engine sent (one JSON line).
func setGitHosts(line string) string {
	m := map[string]gitproxy.Host{}
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		return "error bad hosts\n"
	}
	for h, v := range m {
		if !gitHostRE.MatchString(h) || (v.Token != "gh" && v.Token != "vault" && v.Token != "az") || (v.TokenKey != "" && !gitTokenKeyRE.MatchString(v.TokenKey)) {
			return "error bad host " + h + "\n"
		}
		for _, p := range v.Patterns {
			if !gitHostRE.MatchString(p) || p == "*" || p == "**" {
				return "error bad host pattern " + p + "\n"
			}
		}
		urls := []string{v.URL}
		for _, u := range v.Upstreams {
			urls = append(urls, u)
		}
		for _, x := range urls {
			if x == "" {
				continue
			}
			if u, err := url.Parse(x); err != nil || u.Scheme != "https" {
				return "error bad URL for " + h + "\n"
			}
		}
	}
	os.MkdirAll(gitConfDir, 0o700)
	b, _ := json.Marshal(m)
	if err := os.WriteFile(gitHostsFile+".new", b, 0o600); err != nil {
		return "error " + err.Error() + "\n"
	}
	if err := os.Rename(gitHostsFile+".new", gitHostsFile); err != nil {
		return "error " + err.Error() + "\n"
	}
	unix.Sync()
	return "ok\n"
}

func gitToken(host string, h gitproxy.Host) (string, error) {
	switch h.Token {
	case "vault":
		key := h.TokenKey
		if key == "" {
			key = host
		}
		b, err := os.ReadFile(filepath.Join(gitConfDir, "tokens", key))
		if err != nil {
			// Vaults from before presets saved it under the host name.
			b, err = os.ReadFile(filepath.Join(gitConfDir, "tokens", host))
		}
		if err != nil {
			return "", fmt.Errorf("no token for %s: run cv-git-token %s in the vault's Shell", host, key)
		}
		return strings.TrimSpace(string(b)), nil
	case "az":
		return azDevOpsToken()
	case "gh":
		name, _, _ := strings.Cut(host, ":")
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, "gh", "auth", "token", "--hostname", name)
		c.Env, c.Dir = env, "/root"
		rel, err := inRoot(c)
		if err != nil {
			return "", fmt.Errorf("GitHub CLI isn't in this vault: add the GitHub CLI plugin, or pick \"token set in the Shell\" for %s", name)
		}
		defer rel()
		out, err := c.Output() // stdout only: the token
		if err != nil {
			return "", fmt.Errorf("GitHub CLI isn't signed in to %s in this vault: sign in from its tab", name)
		}
		return strings.TrimSpace(string(out)), nil
	}
	return "", errors.New("no token source for " + host)
}

// gitRT shares one Transport (one per request leaks connections, e13 G7),
// rebuilt when /root/.cv/git/ca.pem changes.
type gitRT struct {
	mu  sync.Mutex
	t   *http.Transport
	mod time.Time
}

func gitTransport() http.RoundTripper { return &gitRT{} }

func (g *gitRT) RoundTrip(r *http.Request) (*http.Response, error) {
	var mod time.Time
	if st, err := os.Stat(filepath.Join(gitConfDir, "ca.pem")); err == nil {
		mod = st.ModTime()
	}
	g.mu.Lock()
	if g.t == nil || !mod.Equal(g.mod) {
		if g.t != nil {
			g.t.CloseIdleConnections()
		}
		g.t, g.mod = newGitTransport(), mod
	}
	t := g.t
	g.mu.Unlock()
	return t.RoundTrip(r)
}

func newGitTransport() *http.Transport {
	pool, _ := x509.SystemCertPool()
	if pool == nil {
		pool = x509.NewCertPool()
	}
	if pem, err := os.ReadFile(filepath.Join(gitConfDir, "ca.pem")); err == nil {
		pool.AppendCertsFromPEM(pem)
	}
	egress, _ := url.Parse("http://127.0.0.1:3128")
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = http.ProxyURL(egress)
	t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	t.ForceAttemptHTTP2 = false
	t.DisableCompression = true // pass bodies through untouched
	t.MaxIdleConnsPerHost = 4
	t.IdleConnTimeout = 30 * time.Second
	return t
}

// Azure DevOps' Entra app id: tokens for it work for git over HTTPS.
const azDevOpsResource = "499b84ac-1321-427f-aa17-267ca6975798"

var azTok struct {
	sync.Mutex
	token string
	until time.Time
}

// azDevOpsToken asks the Azure CLI in this vault for an Azure DevOps token,
// kept for 10 minutes (they last about an hour) so a clone doesn't start az
// for every request. It never leaves the vault.
func azDevOpsToken() (string, error) {
	azTok.Lock()
	defer azTok.Unlock()
	if azTok.token != "" && time.Now().Before(azTok.until) {
		return azTok.token, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "az", "account", "get-access-token", "--resource", azDevOpsResource, "--query", "accessToken", "-o", "tsv")
	c.Env, c.Dir = env, "/root"
	rel, err := inRoot(c)
	if err != nil {
		return "", errors.New("Azure CLI isn't in this vault: add the Azure CLI plugin, or pick \"token set in the Shell\" for Azure DevOps")
	}
	defer rel()
	out, err := c.Output() // stdout only: the token
	if err != nil || len(strings.TrimSpace(string(out))) == 0 {
		return "", errors.New("Azure CLI isn't signed in in this vault: sign in from its tab")
	}
	azTok.token, azTok.until = strings.TrimSpace(string(out)), time.Now().Add(10*time.Minute)
	return azTok.token, nil
}
