package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// tokenRunner answers `gh auth token` with a fixed token, or fails.
type tokenRunner struct{ token string }

func (r tokenRunner) Run(_ context.Context, req RunRequest) (RunResult, error) {
	if strings.Join(req.Args, " ") == "auth token --hostname github.com" && r.token != "" {
		return RunResult{Stdout: []byte(r.token + "\n")}, nil
	}
	return RunResult{ExitCode: 1, Stderr: []byte("no oauth token")}, nil
}

type seen struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (s *seen) add(r *http.Request) {
	s.mu.Lock()
	s.reqs = append(s.reqs, r.Clone(context.Background()))
	s.mu.Unlock()
}

// proxyFixture runs the api proxy on a unix socket with a fake GitHub
// behind it (every host dials the fake), and returns a client that talks
// to the socket the way gh's http_unix_socket does.
func proxyFixture(t *testing.T, token string) (*http.Client, *seen) {
	t.Helper()
	got := &seen{}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.add(r)
		w.Header().Set("Set-Cookie", "session=x")
		w.Header().Set("X-OAuth-Scopes", "repo")
		_ = json.NewEncoder(w).Encode(map[string]string{"login": "octo-example", "path": r.URL.Path})
	}))
	t.Cleanup(upstream.Close)
	addr := upstream.Listener.Addr().String()
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return tls.Dial(network, addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test server
		},
	}
	d := &daemon{cfg: config{Vault: "prod", Runner: tokenRunner{token: token}, HTTP: &http.Client{Transport: tr}}}
	sock := filepath.Join(t.TempDir(), "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = serveAPI(ctx, ln, d); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	return client, got
}

func get(t *testing.T, c *http.Client, url, auth string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	req.Header.Set("Cookie", "mac=1")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

// gh sends a placeholder token from the exported hosts.yml; GitHub must
// see only the vault's token, never the placeholder or the Mac's cookie.
func TestAPIProxySwapsToken(t *testing.T) {
	const vaultToken = "gho_vaultTokenForTestsOnly000000000"
	c, got := proxyFixture(t, vaultToken)
	resp, body := get(t, c, "http://api.github.com/user", "token cv-vault-placeholder")
	if resp.StatusCode != 200 || !strings.Contains(body, "octo-example") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatal("GitHub's cookie reached the Mac")
	}
	if resp.Header.Get("X-OAuth-Scopes") != "repo" {
		t.Fatal("scopes header lost (gh auth status reads it)")
	}
	if strings.Contains(body, vaultToken) {
		t.Fatal("token in the response")
	}
	got.mu.Lock()
	defer got.mu.Unlock()
	if len(got.reqs) != 1 {
		t.Fatalf("upstream saw %d requests", len(got.reqs))
	}
	r := got.reqs[0]
	if r.Header.Get("Authorization") != "token "+vaultToken {
		t.Fatal("upstream did not get the vault's token")
	}
	if r.Header.Get("Cookie") != "" || strings.Contains(r.Header.Get("Authorization"), "placeholder") {
		t.Fatal("the Mac's credentials reached GitHub")
	}
	if r.Host != "api.github.com" || r.URL.Path != "/user" {
		t.Fatalf("upstream host %q path %q", r.Host, r.URL.Path)
	}
}

func TestAPIProxyRefusesOtherHosts(t *testing.T) {
	c, got := proxyFixture(t, "gho_x")
	resp, body := get(t, c, "http://example.com/steal", "token cv-vault-placeholder")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "not a GitHub host") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if len(got.reqs) != 0 {
		t.Fatal("a refused host was forwarded")
	}
}

func TestAPIProxySignedOut(t *testing.T) {
	c, _ := proxyFixture(t, "")
	resp, body := get(t, c, "http://api.github.com/user", "")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "not signed in to GitHub in vault prod") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
}
