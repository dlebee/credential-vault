package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestConfigFromEnv(t *testing.T) {
	t.Parallel()
	standin := buildStandin(t)
	dir := t.TempDir()
	cases := []struct {
		name    string
		env     map[string]string
		wantErr string
	}{
		{
			name: "ok",
			env: map[string]string{
				"CV_VAULT":          "prod",
				"CV_CONTROL_SOCKET": filepath.Join(dir, "c.sock"),
				"CV_GH_BIN":         standin,
				"GH_CONFIG_DIR":     filepath.Join(dir, "gh"),
			},
		},
		{name: "missing vault", env: map[string]string{"CV_CONTROL_SOCKET": "c", "CV_GH_BIN": standin}, wantErr: "CV_VAULT"},
		{name: "missing control", env: map[string]string{"CV_VAULT": "prod", "CV_GH_BIN": standin}, wantErr: "CV_CONTROL_SOCKET"},
		{name: "bad poll", env: map[string]string{"CV_VAULT": "prod", "CV_CONTROL_SOCKET": "c", "CV_GH_BIN": standin, "CV_GH_POLL_MS": "nope"}, wantErr: "CV_GH_POLL_MS"},
		{
			name: "home",
			env: map[string]string{
				"CV_VAULT":          "prod",
				"CV_CONTROL_SOCKET": filepath.Join(dir, "c.sock"),
				"CV_GH_BIN":         standin,
				"HOME":              filepath.Join(dir, "home"),
			},
		},
		{
			name:    "no home",
			env:     map[string]string{"CV_VAULT": "prod", "CV_CONTROL_SOCKET": filepath.Join(dir, "c.sock"), "CV_GH_BIN": standin},
			wantErr: "HOME",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := configFromEnv(func(k string) string { return tc.env[k] })
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(cfg.ConfigDir, "cv-github-cli-") {
					t.Fatalf("config dir %s is a shared temp folder", cfg.ConfigDir)
				}
				if _, err := os.Stat("/tmp/cv-github-cli-prod"); err == nil {
					t.Fatal("created /tmp/cv-github-cli-prod")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err=%v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestResolveConfigDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	explicit := filepath.Join(dir, "explicit")
	got, err := resolveConfigDir(explicit, dir)
	if err != nil || got != explicit {
		t.Fatalf("explicit: got %q, %v", got, err)
	}
	// gh's own default under the vault's one home.
	got, err = resolveConfigDir("", dir)
	if err != nil || got != filepath.Join(dir, ".config", "gh") {
		t.Fatalf("home: got %q, %v", got, err)
	}
	if _, err := resolveConfigDir("", ""); err == nil {
		t.Fatal("no HOME accepted")
	}
	if _, err := resolveConfigDir("", "relative"); err == nil {
		t.Fatal("relative HOME accepted")
	}
}

func TestHandleRPC(t *testing.T) {
	standin := buildStandin(t)
	cfg := testConfig(t, standin, "")
	d := &daemon{cfg: cfg}
	d.login.set(LoginState{State: loginIdle})

	cases := []struct {
		name     string
		line     string
		wantNil  bool
		wantCode int
		wantKey  string
	}{
		{name: "status", line: `{"jsonrpc":"2.0","id":1,"method":"status"}`, wantKey: "signedIn"},
		{name: "unknown", line: `{"jsonrpc":"2.0","id":2,"method":"nope"}`, wantCode: codeMethodNotFound},
		{name: "parse", line: `{`, wantCode: codeParseError},
		{name: "notification", line: `{"jsonrpc":"2.0","method":"status"}`, wantNil: true},
		{name: "empty", line: "  ", wantNil: true},
		{name: "switch missing user", line: `{"jsonrpc":"2.0","id":3,"method":"switch","params":{}}`, wantCode: codeInternal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := d.handleRPC(context.Background(), []byte(tc.line))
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
				if resp.Error != nil && strings.Contains(resp.Error.Message, "gho_") {
					t.Fatal("token leaked in error")
				}
				return
			}
			raw, err := json.Marshal(resp.Result)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(raw), tc.wantKey) {
				t.Fatalf("result %s missing %s", raw, tc.wantKey)
			}
			if strings.Contains(string(raw), "gho_") {
				t.Fatal("token leaked in status")
			}
		})
	}
}

func TestStatusSwitchLogoutToken(t *testing.T) {
	standin := buildStandin(t)
	cfg := testConfig(t, standin, "")
	seedAccounts(t, cfg.ConfigDir, []map[string]any{
		{"login": "octo-a", "host": "github.com", "active": true, "scopes": []string{"repo", "read:org", "workflow"}, "token": "gho_aaa"},
		{"login": "octo-b", "host": "github.com", "active": false, "scopes": []string{"repo"}, "token": "gho_bbb"},
	})

	cfgSock, cancel, errc := startDaemon(t, cfg)
	defer stopDaemon(t, cancel, errc)

	conn := dialUnix(t, cfgSock.ControlSocket)
	defer conn.Close()

	st := rpcCall(t, conn, 1, "status", nil)
	if st["signedIn"] != true || st["active"] != "octo-a" {
		t.Fatalf("status %+v", st)
	}
	raw, _ := json.Marshal(st)
	if strings.Contains(string(raw), "gho_") {
		t.Fatal("token in status")
	}
	accounts, _ := st["accounts"].([]any)
	if len(accounts) != 2 {
		t.Fatalf("accounts %v", st["accounts"])
	}

	st = rpcCall(t, conn, 2, "switch", map[string]string{"user": "octo-b", "host": "github.com"})
	if st["active"] != "octo-b" {
		t.Fatalf("after switch %+v", st)
	}

	if rpcCallAllowError(t, conn, 3, "token", map[string]string{"host": "github.com"}) == nil {
		t.Fatal("the old token method still answers")
	}
	// Git's integration: the hosts gh signs in to, and the active
	// account's token only for those hosts.
	hosts := rpcCall(t, conn, 3, callGitHosts, nil)
	if hosts["signedIn"] != true || hosts["account"] != "octo-b" || fmt.Sprint(hosts["hosts"]) != "[github.com]" {
		t.Fatalf("git-hosts %+v", hosts)
	}
	tok := rpcCall(t, conn, 3, callGitCredential, map[string]string{"host": "github.com"})
	if tok["token"] != "gho_bbb" || tok["username"] != "x-access-token" || tok["scheme"] != "basic" {
		t.Fatalf("git-credential %+v", tok)
	}
	if rpcCallAllowError(t, conn, 3, callGitCredential, map[string]string{"host": "gitlab.com"}) == nil {
		t.Fatal("token given for a host gh is not signed in to")
	}

	st = rpcCall(t, conn, 4, "logout", map[string]string{"user": "octo-b", "host": "github.com"})
	if st["active"] != "octo-a" {
		t.Fatalf("after logout %+v", st)
	}
}

func TestDeviceLoginPendingThenSuccess(t *testing.T) {
	standin := buildStandin(t)
	gh := newFakeGitHub(t)
	cfg := testConfig(t, standin, gh.URL)
	cfg.PollWait = 20 * time.Millisecond
	cfg.HTTP = gh.Client()
	cfg.Sleep = func(ctx context.Context, d time.Duration) error {
		if d > 100*time.Millisecond {
			d = 20 * time.Millisecond
		}
		return sleepCtx(ctx, d)
	}

	cfgSock, cancel, errc := startDaemon(t, cfg)
	defer stopDaemon(t, cancel, errc)
	conn := dialUnix(t, cfgSock.ControlSocket)
	defer conn.Close()

	login := rpcCall(t, conn, 1, "login", nil)
	loginObj, _ := login["login"].(map[string]any)
	if loginObj["code"] != "LAB1-CODE" {
		t.Fatalf("login %+v", login)
	}

	st := rpcCall(t, conn, 2, "status", nil)
	if st["signedIn"] == true {
		t.Fatal("signed in before approval")
	}
	loginState, _ := st["login"].(map[string]any)
	if loginState["state"] != "waiting" || loginState["code"] != "LAB1-CODE" {
		t.Fatalf("waiting status %+v", st)
	}

	gh.approve()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st = rpcCall(t, conn, 3, "status", nil)
		if st["signedIn"] == true && st["active"] == "lab-user" {
			raw, _ := json.Marshal(st)
			if strings.Contains(string(raw), "gho_") {
				t.Fatal("token leaked after login")
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("login did not complete: %+v", st)
}

func TestLoginCancel(t *testing.T) {
	standin := buildStandin(t)
	gh := newFakeGitHub(t)
	cfg := testConfig(t, standin, gh.URL)
	cfg.PollWait = 20 * time.Millisecond
	cfg.HTTP = gh.Client()

	cfgSock, cancel, errc := startDaemon(t, cfg)
	defer stopDaemon(t, cancel, errc)
	conn := dialUnix(t, cfgSock.ControlSocket)
	defer conn.Close()

	_ = rpcCall(t, conn, 1, "login", nil)
	_ = rpcCall(t, conn, 2, "loginCancel", nil)
	st := rpcCall(t, conn, 3, "status", nil)
	loginState, _ := st["login"].(map[string]any)
	if loginState["state"] != "idle" {
		t.Fatalf("after cancel %+v", st)
	}
}

func TestOutputCap(t *testing.T) {
	r := execRunner{bin: "/bin/echo", outputCap: 4}
	_, err := r.Run(context.Background(), RunRequest{Args: []string{"abcdefghij"}, Timeout: time.Second})
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("err=%v", err)
	}
}

func TestSIGTERMExits(t *testing.T) {
	standin := buildStandin(t)
	bin := buildCLI(t)
	dir := t.TempDir()
	control := filepath.Join(dir, "c.sock")
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"CV_VAULT=prod",
		"CV_CONTROL_SOCKET="+control,
		"CV_GH_BIN="+standin,
		"GH_CONFIG_DIR="+filepath.Join(dir, "gh"),
	)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitFile(t, control)
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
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
		t.Fatal("cli did not exit after interrupt")
	}
}

func testConfig(t *testing.T, standin, origin string) config {
	t.Helper()
	dir := t.TempDir()
	cfg := config{
		Vault:         "prod",
		ControlSocket: filepath.Join(dir, "c.sock"),
		ConfigDir:     filepath.Join(dir, "gh"),
		GHBin:         standin,
		GitHubOrigin:  origin,
		PollWait:      20 * time.Millisecond,
		Runner:        execRunner{bin: standin, outputCap: defaultOutputCap},
		HTTP:          http.DefaultClient,
		Now:           time.Now,
		Sleep:         sleepCtx,
	}
	if cfg.GitHubOrigin == "" {
		cfg.GitHubOrigin = "https://github.com"
	}
	if err := os.MkdirAll(cfg.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func startDaemon(t *testing.T, cfg config) (config, context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg) }()
	waitFile(t, cfg.ControlSocket)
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

func rpcCallAllowError(t *testing.T, conn net.Conn, id int, method string, params any) *rpcError {
	t.Helper()
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "%s\n", b); err != nil {
		t.Fatal(err)
	}
	line := readReply(t, conn)
	if strings.Contains(string(line), "gho_") {
		t.Fatal("token leaked in reply")
	}
	var resp struct {
		Result map[string]any `json:"result"`
		Error  *rpcError      `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("reply %s: %v", line, err)
	}
	return resp.Error
}

func rpcCall(t *testing.T, conn net.Conn, id int, method string, params any) map[string]any {
	t.Helper()
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "%s\n", b); err != nil {
		t.Fatal(err)
	}
	line := readReply(t, conn)
	var resp struct {
		Result map[string]any `json:"result"`
		Error  *rpcError      `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("reply %s: %v", line, err)
	}
	if resp.Error != nil {
		t.Fatalf("%s error %+v", method, resp.Error)
	}
	return resp.Result
}

func seedAccounts(t *testing.T, dir string, accounts []map[string]any) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"accounts": accounts})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "standin-accounts.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

type fakeGitHub struct {
	*httptest.Server
	mu       sync.Mutex
	approved bool
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	g := &fakeGitHub{}
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/login/device/code":
			g.mu.Lock()
			g.approved = false
			g.mu.Unlock()
			writeJSON(w, map[string]any{
				"device_code":      "lab-github-device",
				"user_code":        "LAB1-CODE",
				"verification_uri": "https://github.com/login/device",
				"expires_in":       900,
				"interval":         1,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/login/oauth/access_token":
			g.mu.Lock()
			ok := g.approved
			g.mu.Unlock()
			if !ok {
				writeJSON(w, map[string]any{"error": "authorization_pending", "error_description": "pending"})
				return
			}
			writeJSON(w, map[string]any{"access_token": "gho_lab", "token_type": "bearer", "scope": "repo"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(g.Close)
	return g
}

func (g *fakeGitHub) approve() {
	g.mu.Lock()
	g.approved = true
	g.mu.Unlock()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func buildStandin(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "gh")
	cmd := exec.Command("go", "build", "-trimpath", "-o", bin, ".")
	cmd.Dir = filepath.Join(moduleRoot(t), "standin")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build standin: %v\n%s", err, out)
	}
	return bin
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

func moduleRoot(t *testing.T) string {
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

// loginNotes counts the loginChanged notifications readReply skipped.
var loginNotes atomic.Int32

// readReply returns the next reply line, skipping (and counting) the
// daemon's notifications. It reads byte by byte so two lines that arrive
// together are not lost between calls.
func readReply(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	for {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var line []byte
		buf := make([]byte, 1)
		for {
			if _, err := conn.Read(buf); err != nil {
				t.Fatal(err)
			}
			line = append(line, buf[0])
			if buf[0] == '\n' {
				break
			}
		}
		if strings.Contains(string(line), `"method":"loginChanged"`) {
			loginNotes.Add(1)
			continue
		}
		return line
	}
}
