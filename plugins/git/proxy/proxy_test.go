package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func init() {
	switch filepath.Base(os.Args[0]) {
	case "git":
		if len(os.Args) > 1 && os.Args[1] == "--version" {
			fmt.Println("git version 2.47.1")
			os.Exit(0)
		}
		os.Exit(1)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		env     map[string]string
		wantErr string
	}{
		{name: "ok", env: map[string]string{"CV_VAULT": "prod", "CV_CONTROL_SOCKET": "/tmp/c.sock", "CV_CHANNEL_GIT_SOCKET": "/tmp/g.sock", "CV_DATA_DIR": "/tmp/git-data"}},
		{name: "missing vault", env: map[string]string{"CV_CONTROL_SOCKET": "c", "CV_CHANNEL_GIT_SOCKET": "g", "CV_DATA_DIR": "d"}, wantErr: "CV_VAULT"},
		{name: "missing control", env: map[string]string{"CV_VAULT": "prod", "CV_CHANNEL_GIT_SOCKET": "g", "CV_DATA_DIR": "d"}, wantErr: "CV_CONTROL_SOCKET"},
		{name: "missing git", env: map[string]string{"CV_VAULT": "prod", "CV_CONTROL_SOCKET": "c", "CV_DATA_DIR": "d"}, wantErr: "CV_CHANNEL_GIT_SOCKET"},
		{name: "missing data", env: map[string]string{"CV_VAULT": "prod", "CV_CONTROL_SOCKET": "c", "CV_CHANNEL_GIT_SOCKET": "g"}, wantErr: "CV_DATA_DIR"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := configFromEnv(func(k string) string { return tc.env[k] })
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err=%v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestMatchPattern(t *testing.T) {
	t.Parallel()
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"github.com", "github.com", true},
		{"github.com", "gitlab.com", false},
		{"*.visualstudio.com", "org.visualstudio.com", true},
		{"*.visualstudio.com", "visualstudio.com", false},
		{"*.visualstudio.com", "a.b.visualstudio.com", false},
		{"*", "github.com", false},
	}
	for _, tc := range cases {
		t.Run(tc.pattern+"/"+tc.host, func(t *testing.T) {
			if got := matchPattern(tc.pattern, tc.host); got != tc.want {
				t.Fatalf("match %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHandleRPC(t *testing.T) {
	dir := t.TempDir()
	st, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config{Vault: "prod", Now: func() time.Time { return time.Date(2026, 12, 18, 15, 4, 5, 0, time.UTC) }, store: st, Runner: ExecRunner{}}
	cases := []struct {
		name    string
		line    string
		wantNil bool
		wantErr int
	}{
		{name: "ping", line: `{"jsonrpc":"2.0","id":1,"method":"ping"}`},
		{name: "unknown", line: `{"jsonrpc":"2.0","id":2,"method":"nope"}`, wantErr: codeMethodNotFound},
		{name: "parse", line: `{`, wantErr: codeParseError},
		{name: "notification", line: `{"jsonrpc":"2.0","method":"ping"}`, wantNil: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := handleRPC([]byte(tc.line), cfg)
			if tc.wantNil {
				if got != nil {
					t.Fatalf("got %s", got)
				}
				return
			}
			var resp rpcResponse
			if err := json.Unmarshal(got, &resp); err != nil {
				t.Fatal(err)
			}
			if tc.wantErr != 0 {
				if resp.Error == nil || resp.Error.Code != tc.wantErr {
					t.Fatalf("error %+v", resp.Error)
				}
			}
		})
	}
}

func TestPasteTokenStaysInStore(t *testing.T) {
	standin := standinDir(t)
	t.Setenv("PATH", standin+string(os.PathListSeparator)+os.Getenv("PATH"))
	cfg, cancel, errc := startProxy(t, "prod")
	defer stopProxy(t, cancel, errc)

	rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":1,"method":"setHosts","params":{"hosts":["github.com"]}}`)
	rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":2,"method":"saveHost","params":{"id":"github","token":"paste","push":"denied"}}`)
	rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":3,"method":"prepareSecret","params":{"id":"github"}}`)
	deliverSecret(t, cfg.SecretSocket, []byte("gho_lab"))

	st := rpc(t, cfg.ControlSocket, `{"jsonrpc":"2.0","id":4,"method":"status"}`)
	if strings.Contains(string(st), "gho_lab") {
		t.Fatal("pasted token leaked on control")
	}
	var status struct {
		Result struct {
			LocalToken string `json:"localToken"`
			GitVersion string `json:"gitVersion"`
			Hosts      []struct {
				ID       string `json:"id"`
				HasPaste bool   `json:"hasPaste"`
			} `json:"hosts"`
		} `json:"result"`
	}
	if err := json.Unmarshal(st, &status); err != nil {
		t.Fatal(err)
	}
	if status.Result.LocalToken == "" || status.Result.GitVersion != "2.47.1" {
		t.Fatalf("status %+v", status.Result)
	}
	if len(status.Result.Hosts) == 0 || !status.Result.Hosts[0].HasPaste {
		t.Fatalf("paste was not stored: %+v", status.Result.Hosts)
	}
}

func startProxy(t *testing.T, vault string) (config, context.CancelFunc, <-chan error) {
	t.Helper()
	dir := t.TempDir()
	cfg := config{
		Vault:         vault,
		ControlSocket: filepath.Join(dir, "c.sock"),
		GitSocket:     filepath.Join(dir, "g.sock"),
		SecretSocket:  filepath.Join(dir, "s.sock"),
		DataDir:       filepath.Join(dir, "data"),
		Runner:        ExecRunner{},
		Now:           time.Now,
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg) }()
	waitFile(t, cfg.ControlSocket)
	waitFile(t, cfg.GitSocket)
	waitFile(t, cfg.SecretSocket)
	return cfg, cancel, errc
}

func stopProxy(t *testing.T, cancel context.CancelFunc, errc <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Errorf("serve: %v", err)
		}
	case <-time.After(10 * time.Second): // serve itself gives open connections two
		t.Error("serve did not stop")
	}
}

func rpc(t *testing.T, socket, line string) []byte {
	t.Helper()
	conn := dialUnix(t, socket)
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "%s\n", line); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var resp struct {
		Error *rpcError `json:"error"`
	}
	if err := json.Unmarshal(got, &resp); err != nil {
		t.Fatalf("rpc %s: %v", got, err)
	}
	if resp.Error != nil {
		t.Fatalf("rpc error %+v for %s", resp.Error, line)
	}
	return got
}

func deliverSecret(t *testing.T, socket string, secret []byte) {
	t.Helper()
	conn := dialUnix(t, socket)
	defer conn.Close()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(secret)))
	if _, err := conn.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(secret); err != nil {
		t.Fatal(err)
	}
	ack, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(ack) != "ok" {
		t.Fatalf("ack %q", ack)
	}
}

func waitFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", path)
}

func dialUnix(t *testing.T, path string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		conn, err := net.Dial("unix", path)
		if err == nil {
			return conn
		}
		last = err
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("dial %s: %v", path, last)
	return nil
}

func unixHTTPClient(socket string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
		},
	}
}

func standinDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"git", "az"} {
		if err := os.Symlink(exe, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
