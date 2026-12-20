package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestConfigFromEnv(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		env     map[string]string
		wantErr string
	}{
		{
			name: "ok",
			env: map[string]string{
				"CV_VAULT":              "prod",
				"CV_CONTROL_SOCKET":     "/tmp/c.sock",
				"CV_CHANNEL_API_SOCKET": "/tmp/a.sock",
				"CV_DATA_DIR":           "/tmp/hello-data",
			},
		},
		{name: "missing vault", env: map[string]string{"CV_CONTROL_SOCKET": "c", "CV_CHANNEL_API_SOCKET": "a", "CV_DATA_DIR": "d"}, wantErr: "CV_VAULT"},
		{name: "missing control", env: map[string]string{"CV_VAULT": "prod", "CV_CHANNEL_API_SOCKET": "a", "CV_DATA_DIR": "d"}, wantErr: "CV_CONTROL_SOCKET"},
		{name: "missing api", env: map[string]string{"CV_VAULT": "prod", "CV_CONTROL_SOCKET": "c", "CV_DATA_DIR": "d"}, wantErr: "CV_CHANNEL_API_SOCKET"},
		{name: "missing data", env: map[string]string{"CV_VAULT": "prod", "CV_CONTROL_SOCKET": "c", "CV_CHANNEL_API_SOCKET": "a"}, wantErr: "CV_DATA_DIR"},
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

func TestHandleRPC(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 12, 18, 15, 4, 5, 0, time.UTC)
	cfg := &config{Vault: "prod", Now: func() time.Time { return fixed }}

	cases := []struct {
		name       string
		line       string
		wantNil    bool
		wantCode   int
		wantPong   bool
		wantMethod string
	}{
		{name: "ping", line: `{"jsonrpc":"2.0","id":1,"method":"ping"}`, wantPong: true},
		{name: "unknown", line: `{"jsonrpc":"2.0","id":2,"method":"nope"}`, wantCode: codeMethodNotFound},
		{name: "parse", line: `{`, wantCode: codeParseError},
		{name: "notification", line: `{"jsonrpc":"2.0","method":"ping"}`, wantNil: true},
		{name: "empty", line: "  ", wantNil: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := handleRPC([]byte(tc.line), cfg)
			if tc.wantNil {
				if got != nil {
					t.Fatalf("got %s, want no reply", got)
				}
				return
			}
			var resp rpcResponse
			if err := json.Unmarshal(got, &resp); err != nil {
				t.Fatalf("reply %s: %v", got, err)
			}
			if tc.wantPong {
				raw, err := json.Marshal(resp.Result)
				if err != nil {
					t.Fatal(err)
				}
				var result struct {
					Pong  bool   `json:"pong"`
					Vault string `json:"vault"`
					Time  string `json:"time"`
				}
				if err := json.Unmarshal(raw, &result); err != nil {
					t.Fatal(err)
				}
				if !result.Pong || result.Vault != "prod" || result.Time != "2026-12-18T15:04:05Z" {
					t.Fatalf("result %+v", result)
				}
				return
			}
			if resp.Error == nil || resp.Error.Code != tc.wantCode {
				t.Fatalf("error %+v, want code %d", resp.Error, tc.wantCode)
			}
		})
	}
}

func TestPingAndHTTP(t *testing.T) {
	cfg, cancel, errc := startDaemon(t, "prod")
	defer stopDaemon(t, cancel, errc)

	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "%s\n", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); err != nil {
		t.Fatal(err)
	}
	line := readLine(t, conn)
	var resp struct {
		Result struct {
			Pong  bool   `json:"pong"`
			Vault string `json:"vault"`
			Time  string `json:"time"`
		} `json:"result"`
		Error *rpcError `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("ping reply %s: %v", line, err)
	}
	if resp.Error != nil {
		t.Fatalf("ping error %+v", resp.Error)
	}
	if !resp.Result.Pong || resp.Result.Vault != "prod" {
		t.Fatalf("ping result %+v", resp.Result)
	}
	if _, err := time.Parse(time.RFC3339, resp.Result.Time); err != nil {
		t.Fatalf("time %q: %v", resp.Result.Time, err)
	}

	if _, err := fmt.Fprintf(conn, "%s\n", `{"jsonrpc":"2.0","id":2,"method":"missing"}`); err != nil {
		t.Fatal(err)
	}
	line = readLine(t, conn)
	var errResp struct {
		Error *rpcError `json:"error"`
	}
	if err := json.Unmarshal(line, &errResp); err != nil {
		t.Fatalf("unknown reply %s: %v", line, err)
	}
	if errResp.Error == nil || errResp.Error.Code != codeMethodNotFound {
		t.Fatalf("unknown method error %+v", errResp.Error)
	}

	client := unixHTTPClient(cfg.APISocket)
	httpResp, err := client.Get("http://hellod/")
	if err != nil {
		t.Fatal(err)
	}
	defer httpResp.Body.Close()
	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", httpResp.StatusCode)
	}
	if string(body) != "hello from prod\n" {
		t.Fatalf("body %q", body)
	}
}

func TestPingCountKeptInDataDir(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	start := func() (config, context.CancelFunc, <-chan error) {
		t.Helper()
		cfg := config{
			Vault:         "prod",
			ControlSocket: filepath.Join(dir, "c.sock"),
			APISocket:     filepath.Join(dir, "a.sock"),
			DataDir:       data,
			Now:           time.Now,
		}
		ctx, cancel := context.WithCancel(context.Background())
		errc := make(chan error, 1)
		go func() { errc <- serve(ctx, cfg) }()
		waitFile(t, cfg.ControlSocket)
		waitFile(t, cfg.APISocket)
		return cfg, cancel, errc
	}
	ping := func(cfg config) int {
		t.Helper()
		conn := dialUnix(t, cfg.ControlSocket)
		defer conn.Close()
		if _, err := fmt.Fprintf(conn, "%s\n", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); err != nil {
			t.Fatal(err)
		}
		line := readLine(t, conn)
		var resp struct {
			Result struct {
				Pings int `json:"pings"`
			} `json:"result"`
			Error *rpcError `json:"error"`
		}
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Error != nil {
			t.Fatalf("ping error %+v", resp.Error)
		}
		return resp.Result.Pings
	}

	cfg, cancel, errc := start()
	if got := ping(cfg); got != 1 {
		t.Fatalf("first ping %d", got)
	}
	if got := ping(cfg); got != 2 {
		t.Fatalf("second ping %d", got)
	}
	stopDaemon(t, cancel, errc)

	cfg, cancel, errc = start()
	defer stopDaemon(t, cancel, errc)
	if got := ping(cfg); got != 3 {
		t.Fatalf("ping after restart %d", got)
	}
	if _, err := os.Stat(filepath.Join(data, "state.json")); err != nil {
		t.Fatal(err)
	}
}

func TestSecretAck(t *testing.T) {
	dir := t.TempDir()
	cfg := config{
		Vault:         "prod",
		ControlSocket: filepath.Join(dir, "c.sock"),
		APISocket:     filepath.Join(dir, "a.sock"),
		SecretSocket:  filepath.Join(dir, "s.sock"),
		DataDir:       filepath.Join(dir, "data"),
		Now:           time.Now,
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg) }()
	waitFile(t, cfg.ControlSocket)
	waitFile(t, cfg.APISocket)
	waitFile(t, cfg.SecretSocket)
	defer stopDaemon(t, cancel, errc)

	conn := dialUnix(t, cfg.SecretSocket)
	secret := []byte("s3cret-token")
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(secret)))
	if _, err := conn.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(secret); err != nil {
		t.Fatal(err)
	}
	ack, err := bufio.NewReader(conn).ReadString('\n')
	conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(ack) != "ok" {
		t.Fatalf("ack %q", ack)
	}

	ctrl := dialUnix(t, cfg.ControlSocket)
	defer ctrl.Close()
	if _, err := fmt.Fprintf(ctrl, "%s\n", `{"jsonrpc":"2.0","id":1,"method":"secret"}`); err != nil {
		t.Fatal(err)
	}
	line := readLine(t, ctrl)
	var resp struct {
		Error *rpcError `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Error == nil || resp.Error.Code != codeMethodNotFound {
		t.Fatalf("secret method still answered: %s", line)
	}
}

func TestSIGTERMExits(t *testing.T) {
	bin := buildHellod(t)
	dir := t.TempDir()
	control := filepath.Join(dir, "c.sock")
	api := filepath.Join(dir, "a.sock")

	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"CV_VAULT=prod",
		"CV_CONTROL_SOCKET="+control,
		"CV_CHANNEL_API_SOCKET="+api,
		"CV_DATA_DIR="+filepath.Join(dir, "data"),
	)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitFile(t, control)
	waitFile(t, api)

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("exit: %v", err)
		}
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("hellod did not exit after SIGTERM")
	}
}

func startDaemon(t *testing.T, vault string) (config, context.CancelFunc, <-chan error) {
	t.Helper()
	dir := t.TempDir()
	cfg := config{
		Vault:         vault,
		ControlSocket: filepath.Join(dir, "c.sock"),
		APISocket:     filepath.Join(dir, "a.sock"),
		DataDir:       filepath.Join(dir, "data"),
		Now:           time.Now,
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg) }()
	waitFile(t, cfg.ControlSocket)
	waitFile(t, cfg.APISocket)
	return cfg, cancel, errc
}

func stopDaemon(t *testing.T, cancel context.CancelFunc, errc <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Errorf("serve: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("serve did not stop")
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

func readLine(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func unixHTTPClient(socket string) *http.Client {
	return &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
		},
	}
}

func buildHellod(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "hellod")
	cmd := exec.Command("go", "build", "-trimpath", "-o", bin, ".")
	cmd.Dir = "."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build hellod: %v\n%s", err, out)
	}
	return bin
}
