//go:build fakes

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
)

func TestProxyGitHubAndDeny(t *testing.T) {
	inet := startFakeInternet(t)
	standin := standinDir(t)
	t.Setenv("PATH", standin+string(os.PathListSeparator)+os.Getenv("PATH"))

	cfg, cancel, errc := startProxy(t, "prod")
	defer stopProxy(t, cancel, errc)

	rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":1,"method":"setHosts","params":{"hosts":["github.com"]}}`)
	rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":2,"method":"saveHost","params":{"id":"github","token":"paste","push":"denied"}}`)
	rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":3,"method":"prepareSecret","params":{"id":"github"}}`)
	deliverSecret(t, cfg.SecretSocket, []byte(inetfake.DefaultGitHubToken))

	st := rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":4,"method":"status"}`)
	var status struct {
		Result struct {
			LocalToken string `json:"localToken"`
		} `json:"result"`
	}
	if err := json.Unmarshal(st, &status); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(st), inetfake.DefaultGitHubToken) {
		t.Fatal("pasted token leaked on control")
	}

	cli := unixHTTPClient(cfg.GitSocket)
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/github.com/acme/widgets/info/refs?service=git-upload-pack", nil)
	req.Header.Set("X-CV-Token", status.Result.LocalToken)
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clone refs status %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "service=git-upload-pack") {
		t.Fatalf("body %s", body)
	}

	req, _ = http.NewRequest(http.MethodPost, "http://127.0.0.1/github.com/acme/widgets/git-upload-pack", strings.NewReader("0000"))
	req.Header.Set("X-CV-Token", status.Result.LocalToken)
	resp, err = cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fetch status %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, "http://127.0.0.1/github.com/acme/widgets/info/refs?service=git-receive-pack", nil)
	req.Header.Set("X-CV-Token", status.Result.LocalToken)
	resp, err = cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	deny, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(deny), "pushing to github.com is turned off") {
		t.Fatalf("push deny %d %s", resp.StatusCode, deny)
	}

	rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":5,"method":"saveHost","params":{"id":"github","push":"allowed"}}`)
	req, _ = http.NewRequest(http.MethodGet, "http://127.0.0.1/github.com/acme/widgets/info/refs?service=git-receive-pack", nil)
	req.Header.Set("X-CV-Token", status.Result.LocalToken)
	resp, err = cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("push allow status %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, "http://127.0.0.1/gitlab.com/acme/widgets/info/refs?service=git-upload-pack", nil)
	req.Header.Set("X-CV-Token", status.Result.LocalToken)
	resp, err = cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	miss, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(miss), "not a git host") {
		t.Fatalf("non-matching %d %s", resp.StatusCode, miss)
	}

	req, _ = http.NewRequest(http.MethodGet, "http://127.0.0.1/github.com/acme/widgets/info/refs?service=git-upload-pack", nil)
	resp, err = cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing local token %d", resp.StatusCode)
	}
	_ = inet
}

func TestUnauthorizedBecomesForbidden(t *testing.T) {
	inet := startFakeInternet(t)
	if err := inet.SetRejectTokens(inetfake.ServiceGitHub, true); err != nil {
		t.Fatal(err)
	}
	cfg, cancel, errc := startProxy(t, "prod")
	defer stopProxy(t, cancel, errc)
	rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":1,"method":"setHosts","params":{"hosts":["github.com"]}}`)
	rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":2,"method":"saveHost","params":{"id":"github","token":"paste"}}`)
	rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":3,"method":"prepareSecret","params":{"id":"github"}}`)
	deliverSecret(t, cfg.SecretSocket, []byte(inetfake.DefaultGitHubToken))
	st := rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":4,"method":"status"}`)
	var status struct {
		Result struct {
			LocalToken string `json:"localToken"`
		} `json:"result"`
	}
	_ = json.Unmarshal(st, &status)
	cli := unixHTTPClient(cfg.GitSocket)
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/github.com/acme/widgets/info/refs?service=git-upload-pack", nil)
	req.Header.Set("X-CV-Token", status.Result.LocalToken)
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "rejected the vault's token") {
		t.Fatalf("body %s", body)
	}
}

func startFakeInternet(t *testing.T) *inetfake.Internet {
	t.Helper()
	inet, err := inetfake.Start(inetfake.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, inet.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTPS_PROXY", startInetCONNECT(t, inet))
	t.Setenv("SSL_CERT_FILE", caFile)
	return inet
}

func startInetCONNECT(t *testing.T, inet *inetfake.Internet) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleInetCONNECT(c, inet)
		}
	}()
	return "http://" + ln.Addr().String()
}

func handleInetCONNECT(c net.Conn, inet *inetfake.Internet) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method != http.MethodConnect {
		return
	}
	up, err := inet.DialContext(context.Background(), "tcp", req.Host)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go func() { _, _ = io.Copy(up, br) }()
	_, _ = io.Copy(c, up)
}

// A clone through the proxy uses the token GitHub CLI gives over the
// integration: the fake GitHub accepts only that token.
func TestProxyCloneWithProviderToken(t *testing.T) {
	_ = startFakeInternet(t)
	standin := standinDir(t)
	t.Setenv("PATH", standin+string(os.PathListSeparator)+os.Getenv("PATH"))
	sup := twoProviders()
	sup.creds["github-cli"] = gitCredential{Username: "x-access-token", Token: inetfake.DefaultGitHubToken}

	dir := t.TempDir()
	cfg := config{
		Vault:         "prod",
		ControlSocket: filepath.Join(dir, "c.sock"),
		GitSocket:     filepath.Join(dir, "g.sock"),
		SecretSocket:  filepath.Join(dir, "s.sock"),
		DataDir:       filepath.Join(dir, "data"),
		Integration:   startFakeSupervisor(t, sup),
		Runner:        ExecRunner{},
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg) }()
	waitFile(t, cfg.ControlSocket)
	waitFile(t, cfg.GitSocket)
	defer stopProxy(t, cancel, errc)

	rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":1,"method":"setHosts","params":{"hosts":["github.com"]}}`)
	st := rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":2,"method":"status"}`)
	var status struct {
		Result struct {
			LocalToken string `json:"localToken"`
		} `json:"result"`
	}
	_ = json.Unmarshal(st, &status)
	get := func() int {
		req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/github.com/acme/widgets/info/refs?service=git-upload-pack", nil)
		req.Header.Set("X-CV-Token", status.Result.LocalToken)
		resp, err := unixHTTPClient(cfg.GitSocket).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(); code != http.StatusOK {
		t.Fatalf("clone refs with GitHub CLI's token: %d", code)
	}
}
