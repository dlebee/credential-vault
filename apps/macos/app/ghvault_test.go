package main

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestVaultGitHubRoutes(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "cvgh") // short: a socket path has a limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	export := func(vault, body string) {
		dir := ghExport(root, vault)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config.yml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	v := &vaultGitHub{root: root}
	if got := v.routes(); got != nil {
		t.Fatalf("before the engine: %v", got)
	}
	export("prod", "http_unix_socket: x\n")
	export("off", "")
	export("locked", "http_unix_socket: x\n")
	v.setOpen(func() ([]string, error) { return []string{"plain", "off", "prod", ".."}, nil })
	routes := v.routes()
	if len(routes) != 1 {
		t.Fatalf("routes %v, want prod's only", routes)
	}

	dir := filepath.Join(root, "sockets", "prod", "github-cli")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "api.sock"))
	if err != nil {
		t.Fatal(err)
	}
	var host, auth string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, auth = r.Host, r.Header.Get("Authorization")
		_, _ = io.WriteString(w, r.URL.RequestURI())
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	req, _ := http.NewRequest("GET", "https://api.github.com/repos/a/b/releases?per_page=100", nil)
	resp, err := routes[0].RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "/repos/a/b/releases?per_page=100" || host != "api.github.com" || auth != "" || resp.Request != req || req.URL.Scheme != "https" {
		t.Fatalf("body %q host %q auth %q", body, host, auth)
	}

	v.setOpen(func() ([]string, error) { return nil, errors.New("no list") })
	if got := v.routes(); got != nil {
		t.Fatalf("no vault list: %v", got)
	}
}
