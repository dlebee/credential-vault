package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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
				"CV_VAULT":                 "prod",
				"CV_CONTROL_SOCKET":        "/tmp/c.sock",
				"CV_CHANNEL_SECRET_SOCKET": "/tmp/s.sock",
			},
		},
		{name: "missing vault", env: map[string]string{"CV_CONTROL_SOCKET": "c", "CV_CHANNEL_SECRET_SOCKET": "s"}, wantErr: "CV_VAULT"},
		{name: "missing control", env: map[string]string{"CV_VAULT": "prod", "CV_CHANNEL_SECRET_SOCKET": "s"}, wantErr: "CV_CONTROL_SOCKET"},
		{name: "missing secret", env: map[string]string{"CV_VAULT": "prod", "CV_CONTROL_SOCKET": "c"}, wantErr: "CV_CHANNEL_SECRET_SOCKET"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := configFromEnv(func(k string) string { return tc.env[k] })
			if err == nil && got == nil {
				t.Fatal("nil config")
			}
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
	cfg := testConfig(t, &fakeRunner{version: "5.71.0"})
	cases := []struct {
		name     string
		line     string
		wantNil  bool
		wantCode int
		signedIn bool
	}{
		{name: "status", line: `{"jsonrpc":"2.0","id":1,"method":"status"}`},
		{name: "unknown", line: `{"jsonrpc":"2.0","id":2,"method":"nope"}`, wantCode: codeMethodNotFound},
		{name: "parse", line: `{`, wantCode: codeParseError},
		{name: "notification", line: `{"jsonrpc":"2.0","method":"status"}`, wantNil: true},
		{name: "empty", line: "  ", wantNil: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := handleRPC(context.Background(), []byte(tc.line), cfg)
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
			if tc.wantCode != 0 {
				if resp.Error == nil || resp.Error.Code != tc.wantCode {
					t.Fatalf("error %+v, want code %d", resp.Error, tc.wantCode)
				}
				return
			}
			raw, err := json.Marshal(resp.Result)
			if err != nil {
				t.Fatal(err)
			}
			var st Status
			if err := json.Unmarshal(raw, &st); err != nil {
				t.Fatal(err)
			}
			if st.SignedIn {
				t.Fatalf("signed in without config: %+v", st)
			}
			if st.ToolVersion != "5.71.0" {
				t.Fatalf("version %q", st.ToolVersion)
			}
		})
	}
}

func TestStatusRefreshSignOutStandin(t *testing.T) {
	standin := buildStandin(t)
	cfg, cancel, errc := startDaemon(t, standin)
	defer stopDaemon(t, cancel, errc)

	st := rpcStatus(t, cfg.ControlSocket, "status")
	if st.SignedIn {
		t.Fatalf("want signed out, got %+v", st)
	}
	if st.ToolVersion != "5.71.0" {
		t.Fatalf("tool version %q", st.ToolVersion)
	}

	deliverSecret(t, cfg.SecretSocket, []byte("linode-lab"))

	st = rpcStatus(t, cfg.ControlSocket, "refresh")
	if !st.SignedIn || st.Email != "lab@example.com" {
		t.Fatalf("after token %+v", st)
	}
	if len(st.Clusters) != 1 || st.Clusters[0].Label != "lke-dev" {
		t.Fatalf("clusters %+v", st.Clusters)
	}
	raw, _ := json.Marshal(st)
	if strings.Contains(string(raw), "linode-lab") {
		t.Fatal("token appeared in status")
	}

	st = rpcStatus(t, cfg.ControlSocket, "signOut")
	if st.SignedIn {
		t.Fatalf("still signed in after signOut: %+v", st)
	}
}

func TestSecretRejectsBadToken(t *testing.T) {
	standin := buildStandin(t)
	cfg, cancel, errc := startDaemon(t, standin)
	defer stopDaemon(t, cancel, errc)

	conn := dialUnix(t, cfg.SecretSocket)
	secret := []byte("wrong-token")
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(secret)))
	if _, err := conn.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(secret); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	ack, err := bufio.NewReader(conn).ReadString('\n')
	conn.Close()
	if err == nil && strings.TrimSpace(ack) == "ok" {
		t.Fatal("bad token was acknowledged")
	}

	st := rpcStatus(t, cfg.ControlSocket, "status")
	if st.SignedIn {
		t.Fatalf("signed in with bad token: %+v", st)
	}
}

func TestStatusNeverIncludesToken(t *testing.T) {
	standin := buildStandin(t)
	cfg, cancel, errc := startDaemon(t, standin)
	defer stopDaemon(t, cancel, errc)
	deliverSecret(t, cfg.SecretSocket, []byte("linode-lab"))

	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "%s\n", `{"jsonrpc":"2.0","id":1,"method":"status"}`); err != nil {
		t.Fatal(err)
	}
	line := readLine(t, conn)
	if strings.Contains(string(line), "linode-lab") {
		t.Fatalf("token in rpc reply: %s", line)
	}
}

func TestRunnerCapsAndTimeout(t *testing.T) {
	t.Parallel()
	r := execRunner{bin: "sleep"}
	_, err := r.Run(context.Background(), RunRequest{Args: []string{"2"}, Timeout: 20 * time.Millisecond})
	if err == nil {
		t.Fatal("expected timeout")
	}
}

func TestSIGTERMExits(t *testing.T) {
	bin := buildCLI(t)
	standin := buildStandin(t)
	dir := t.TempDir()
	control := filepath.Join(dir, "c.sock")
	secret := filepath.Join(dir, "s.sock")

	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"CV_VAULT=prod",
		"CV_CONTROL_SOCKET="+control,
		"CV_CHANNEL_SECRET_SOCKET="+secret,
		"CV_LINODE_CLI="+standin,
	)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitFile(t, control)
	waitFile(t, secret)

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
		t.Fatal("cli did not exit after SIGTERM")
	}
}

type fakeRunner struct {
	mu      sync.Mutex
	version string
	calls   []RunRequest
}

func (f *fakeRunner) Run(_ context.Context, req RunRequest) (RunResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	if len(req.Args) == 1 && req.Args[0] == "--version" {
		return RunResult{Stdout: []byte("linode-cli " + f.version + "\n")}, nil
	}
	return RunResult{ExitCode: 1, Stderr: []byte("not configured")}, nil
}

type chmodRunner struct {
	dir string
}

func (c chmodRunner) Run(_ context.Context, req RunRequest) (RunResult, error) {
	if len(req.Args) == 1 && req.Args[0] == "--version" {
		return RunResult{Stdout: []byte("linode-cli 5.71.0\n")}, nil
	}
	if len(req.Args) >= 2 && req.Args[0] == "configure" {
		path := configPath(c.dir)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return RunResult{}, err
		}
		if err := os.WriteFile(path, []byte("[DEFAULT]\ndefault-user = default\n\n[default]\ntoken = linode-lab\n"), 0o644); err != nil {
			return RunResult{}, err
		}
		return RunResult{}, nil
	}
	if len(req.Args) >= 2 && req.Args[0] == "account" {
		return RunResult{Stdout: []byte(`{"email":"lab@example.com"}`)}, nil
	}
	return RunResult{ExitCode: 1, Stderr: []byte("unexpected")}, nil
}

func TestConfigureChmod0600(t *testing.T) {
	dir := t.TempDir()
	cfg := &config{
		Vault:         "prod",
		ControlSocket: filepath.Join(dir, "c.sock"),
		SecretSocket:  filepath.Join(dir, "s.sock"),
		StateDir:      filepath.Join(dir, "state"),
		Runner:        chmodRunner{dir: filepath.Join(dir, "state")},
		Getenv:        os.Getenv,
		Now:           time.Now,
	}
	if err := cfg.applyToken(context.Background(), []byte("linode-lab")); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(configPath(cfg.StateDir))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o, want 0600", st.Mode().Perm())
	}
}

func testConfig(t *testing.T, runner Runner) *config {
	t.Helper()
	dir := t.TempDir()
	return &config{
		Vault:         "prod",
		ControlSocket: filepath.Join(dir, "c.sock"),
		SecretSocket:  filepath.Join(dir, "s.sock"),
		StateDir:      filepath.Join(dir, "state"),
		Runner:        runner,
		Getenv:        os.Getenv,
		Now:           time.Now,
	}
}

func startDaemon(t *testing.T, standin string) (*config, context.CancelFunc, <-chan error) {
	t.Helper()
	dir := t.TempDir()
	cfg := &config{
		Vault:         "prod",
		ControlSocket: filepath.Join(dir, "c.sock"),
		SecretSocket:  filepath.Join(dir, "s.sock"),
		StateDir:      filepath.Join(dir, "state"),
		Runner:        execRunner{bin: standin},
		Getenv: func(k string) string {
			if k == "PATH" {
				return os.Getenv("PATH")
			}
			if k == "CV_LINODE_STANDIN_TOKEN" {
				return "linode-lab"
			}
			return os.Getenv(k)
		},
		Now: time.Now,
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg) }()
	waitFile(t, cfg.ControlSocket)
	waitFile(t, cfg.SecretSocket)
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

func rpcStatus(t *testing.T, socket, method string) Status {
	t.Helper()
	conn := dialUnix(t, socket)
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, `{"jsonrpc":"2.0","id":1,"method":%q}`+"\n", method); err != nil {
		t.Fatal(err)
	}
	line := readLine(t, conn)
	var resp struct {
		Result Status    `json:"result"`
		Error  *rpcError `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("reply %s: %v", line, err)
	}
	if resp.Error != nil {
		t.Fatalf("rpc error %+v", resp.Error)
	}
	return resp.Result
}

func deliverSecret(t *testing.T, socket string, secret []byte) {
	t.Helper()
	conn := dialUnix(t, socket)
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

func buildCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "cli")
	cmd := exec.Command("go", "build", "-trimpath", "-o", bin, ".")
	cmd.Dir = "."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build cli: %v\n%s", err, out)
	}
	return bin
}

func buildStandin(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "linode-cli")
	cmd := exec.Command("go", "build", "-trimpath", "-o", bin, ".")
	cmd.Dir = standinDir(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build standin: %v\n%s", err, out)
	}
	return bin
}

func standinDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(moduleRootFromCLI(t), "testdata", "standin")
}

func moduleRootFromCLI(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(wd) == "cli" {
		return filepath.Dir(wd)
	}
	return wd
}

func TestOAuthScopes(t *testing.T) {
	debug := []byte("> GET /v4/profile\n< HTTP/1.1 200 OK\n< X-OAuth-Scopes: account:read_write images:read_write ips:read_write linodes:read_write\n< Access-Control-Expose-Headers: X-OAuth-Scopes, X-Accepted-OAuth-Scopes, X-Status\n")
	got, ok := oauthScopes(debug)
	if !ok || scopesAllowLKE(got) {
		t.Fatalf("scopes %q ok=%v", got, ok)
	}
	for _, s := range []string{"*", "lke:read_only", "account:read_only lke:read_write"} {
		if !scopesAllowLKE(s) {
			t.Fatalf("%q should allow LKE", s)
		}
	}
	if _, ok := oauthScopes([]byte("no headers here")); ok {
		t.Fatal("found scopes in plain output")
	}
}

// scopeRunner answers like linode-cli for a signed-in token with scopes.
type scopeRunner struct {
	scopes string
	mu     sync.Mutex
	calls  []string
}

func (r *scopeRunner) Run(_ context.Context, req RunRequest) (RunResult, error) {
	r.mu.Lock()
	r.calls = append(r.calls, strings.Join(req.Args, " "))
	r.mu.Unlock()
	switch {
	case len(req.Args) >= 2 && req.Args[0] == "account":
		return RunResult{Stdout: []byte(`[{"email":"lab@example.com"}]`)}, nil
	case len(req.Args) >= 2 && req.Args[0] == "profile":
		return RunResult{Stdout: []byte(`[{"username":"lab"}]`), Stderr: []byte("< X-OAuth-Scopes: " + r.scopes + "\n")}, nil
	case len(req.Args) >= 2 && req.Args[0] == "lke":
		return RunResult{Stdout: []byte(`[{"id":101,"label":"lke-dev","region":"us-east","k8s_version":"1.31"}]`)}, nil
	case len(req.Args) == 1 && req.Args[0] == "--version":
		return RunResult{Stdout: []byte("linode-cli 5.71.0")}, nil
	}
	return RunResult{ExitCode: 2}, nil
}

// A token without the lke scope never asks LKE: Linode is used for more
// than Kubernetes, so that is a quiet empty list, not a failed call.
func TestNoLKEScopeSkipsClusters(t *testing.T) {
	for _, tc := range []struct {
		scopes string
		lke    bool
	}{{"account:read_write linodes:read_write", false}, {"*", true}} {
		dir := t.TempDir()
		if err := writeConfig(dir, []byte("tok-0123456789abcdef")); err != nil {
			t.Fatal(err)
		}
		run := &scopeRunner{scopes: tc.scopes}
		cfg := &config{StateDir: dir, Runner: run, Getenv: func(string) string { return "" }, Now: time.Now}
		list, err := cfg.clusterList(context.Background())
		if err != nil || !list.SignedIn {
			t.Fatalf("%s: %+v %v", tc.scopes, list, err)
		}
		st := cfg.collectStatus(context.Background())
		asked := strings.Contains(strings.Join(run.calls, "\n"), "lke clusters-list")
		if tc.lke {
			if !asked || len(list.Clusters) != 1 || list.Note != "" || len(st.Clusters) != 1 {
				t.Fatalf("full token: list %+v status %+v calls %v", list, st, run.calls)
			}
			continue
		}
		if asked || len(list.Clusters) != 0 || list.Note != noLKEAccess || st.ClustersNote != noLKEAccess || st.Error != "" {
			t.Fatalf("no-lke token: list %+v status %+v calls %v", list, st, run.calls)
		}
	}
}
