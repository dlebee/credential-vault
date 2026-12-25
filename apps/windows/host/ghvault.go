//go:build windows

package host

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/sockend"
)

// vaultGitHub lends the release lookups an open vault's GitHub sign-in when
// GitHub limits anonymous requests. It uses the route gh on the PC uses:
// the GitHub CLI plugin's api socket, whose proxy inside the vault adds the
// token. The app never sees the token, asks for no approval and unlocks
// nothing.
type vaultGitHub struct {
	root string

	mu   sync.Mutex
	open func() ([]string, error)
}

// setOpen sets what lists the open vaults, once the engine is there.
func (v *vaultGitHub) setOpen(open func() ([]string, error)) {
	v.mu.Lock()
	v.open = open
	v.mu.Unlock()
}

// routes returns one route per open vault whose GitHub CLI plugin serves
// the PC. A vault that is not signed in answers 401 and is passed over.
func (v *vaultGitHub) routes() []http.RoundTripper {
	v.mu.Lock()
	open := v.open
	v.mu.Unlock()
	if open == nil {
		return nil
	}
	names, err := open()
	if err != nil {
		return nil
	}
	var out []http.RoundTripper
	for _, n := range names {
		if servesGh(v.root, n) {
			out = append(out, socketRoute(filepath.Join(v.root, "sockets", n, "github-cli", "api.sock")))
		}
	}
	return out
}

// ghExport is the folder the GitHub CLI plugin exports for gh on the PC.
func ghExport(root, vault string) string {
	return filepath.Join(root, "exports", "github-cli", "gh", vault)
}

// servesGh reports whether vault's GitHub CLI plugin serves the PC. An
// empty config.yml means its "gh in Terminal" switch is off.
func servesGh(root, vault string) bool {
	if vault == "" || strings.ContainsAny(vault, `/\`) || vault == "." || vault == ".." {
		return false
	}
	fi, err := os.Stat(filepath.Join(ghExport(root, vault), "config.yml"))
	return err == nil && fi.Size() > 0
}

// socketRoute sends requests as plain HTTP over a unix socket, with the
// real host in Host. The vault's proxy goes on over HTTPS.
type socketRoute string

func (s socketRoute) RoundTrip(req *http.Request) (*http.Response, error) {
	t := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, "unix", string(s))
			if err != nil {
				return nil, err
			}
			return sockend.Conn(c), nil
		},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	out := req.Clone(req.Context())
	out.URL.Scheme = "http"
	out.Host = req.URL.Host
	resp, err := t.RoundTrip(out)
	if resp != nil {
		resp.Request = req // redirects resolve against the real address
	}
	return resp, err
}
