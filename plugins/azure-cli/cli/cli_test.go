package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
				"CV_VAULT":          "prod",
				"CV_CONTROL_SOCKET": "/tmp/c.sock",
			},
		},
		{name: "missing vault", env: map[string]string{"CV_CONTROL_SOCKET": "c"}, wantErr: "CV_VAULT"},
		{name: "missing control", env: map[string]string{"CV_VAULT": "prod"}, wantErr: "CV_CONTROL_SOCKET"},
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

func TestParseDeviceCode(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   string
		url  string
		code string
		ok   bool
	}{
		{
			name: "sample",
			in:   "To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code LABCODE1 to authenticate.",
			url:  "https://microsoft.com/devicelogin",
			code: "LABCODE1",
			ok:   true,
		},
		{name: "missing", in: "hello", ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			url, code, _, ok := parseDeviceCode(tc.in)
			if ok != tc.ok || url != tc.url || code != tc.code {
				t.Fatalf("got %q %q %v", url, code, ok)
			}
		})
	}
}

func TestHandleRPCUnknown(t *testing.T) {
	t.Parallel()
	d := newDaemon(config{Vault: "prod", ConfigDir: t.TempDir(), Runner: &scriptRunner{}})
	cases := []struct {
		name     string
		line     string
		wantNil  bool
		wantCode int
	}{
		{name: "unknown", line: `{"jsonrpc":"2.0","id":2,"method":"nope"}`, wantCode: codeMethodNotFound},
		{name: "parse", line: `{`, wantCode: codeParseError},
		{name: "notification", line: `{"jsonrpc":"2.0","method":"status"}`, wantNil: true},
		{name: "empty", line: "  ", wantNil: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := d.handleRPC([]byte(tc.line))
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
			if resp.Error == nil || resp.Error.Code != tc.wantCode {
				t.Fatalf("error %+v, want code %d", resp.Error, tc.wantCode)
			}
		})
	}
}

func TestDaemonStandinFlow(t *testing.T) {
	bin := buildStandin(t)
	dir := t.TempDir()
	az := filepath.Join(dir, "az")
	if err := os.Symlink(bin, az); err != nil {
		if err := copyFile(bin, az); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config{
		Vault:         "prod",
		ControlSocket: filepath.Join(dir, "c.sock"),
		ConfigDir:     filepath.Join(dir, "azure"),
		AZBin:         az,
		Runner:        ExecRunner{Timeout: 5 * time.Second, MaxOutput: 1 << 20},
		CodeWait:      2 * time.Second,
		Poll:          10 * time.Millisecond,
	}
	t.Setenv("CV_AZ_STANDIN_HOLD", "1")
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg) }()
	waitFile(t, cfg.ControlSocket)
	defer stopDaemon(t, cancel, errc)

	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()

	st := rpcStatus(t, conn, 1, "status")
	if st.State != "signedOut" {
		t.Fatalf("initial state %s", st.State)
	}

	st = rpcStatus(t, conn, 2, "login")
	if st.State != "waiting" {
		t.Fatalf("login state %s %+v", st.State, st)
	}
	if st.DeviceCode != "LABCODE1" || st.DeviceURL != "https://microsoft.com/devicelogin" {
		t.Fatalf("device %+v", st)
	}
	// The page counts down to az's next check (every 5s) and the code's
	// 15-minute expiry.
	exp, err1 := time.Parse(time.RFC3339, st.ExpiresAt)
	next, err2 := time.Parse(time.RFC3339, st.NextCheckAt)
	if err1 != nil || err2 != nil || st.Every != 5 || exp.Sub(next) < 14*time.Minute {
		t.Fatalf("countdown fields %q %q %d", st.ExpiresAt, st.NextCheckAt, st.Every)
	}

	if err := os.WriteFile(filepath.Join(cfg.ConfigDir, "approve"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st = rpcStatus(t, conn, 3, "status")
		if st.State == "signedIn" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st.State != "signedIn" {
		t.Fatalf("after approve state %s", st.State)
	}
	// The daemon pushes loginChanged when the sign-in ends, so the page
	// redraws without a Refresh.
	for i := 0; i < 100 && loginNotes.Load() == 0; i++ {
		_ = rpcStatus(t, conn, 30+i, "status")
		time.Sleep(20 * time.Millisecond)
	}
	if loginNotes.Load() == 0 {
		t.Fatal("no loginChanged notification after sign-in")
	}
	if st.Account != "lab@example.com" || st.Tenant != "Lab Tenant" {
		t.Fatalf("account %+v", st)
	}
	if len(st.Subscriptions) != 2 {
		t.Fatalf("subs %+v", st.Subscriptions)
	}

	// Git's integration: Azure DevOps hosts, and az's Entra token as a
	// bearer credential, only for Azure DevOps.
	var hosts gitHostsAnswer
	if msg := rpcRaw(t, conn, 4, callGitHosts, nil, &hosts); msg != "" {
		t.Fatal(msg)
	}
	if !hosts.SignedIn || hosts.Account != "lab@example.com" || strings.Join(hosts.Hosts, ",") != "dev.azure.com,*.visualstudio.com" {
		t.Fatalf("git-hosts %+v", hosts)
	}
	// Each Azure DevOps organization of the account gets its two URL forms,
	// so git sends https://ORG@dev.azure.com/ and ORG.visualstudio.com remotes
	// to the vault too.
	var prefixes []string
	for _, u := range hosts.URLs {
		prefixes = append(prefixes, u.Prefix+">"+u.Host)
	}
	if got := strings.Join(prefixes, " "); got != "https://Contoso-Lab@dev.azure.com/>dev.azure.com https://contoso-lab.visualstudio.com/>contoso-lab.visualstudio.com https://fabrikam@dev.azure.com/>dev.azure.com https://fabrikam.visualstudio.com/>fabrikam.visualstudio.com" {
		t.Fatalf("urls %s", got)
	}
	for _, host := range []string{"dev.azure.com", "contoso.visualstudio.com"} {
		var c gitCredentialAnswer
		if msg := rpcRaw(t, conn, 5, callGitCredential, map[string]string{"host": host}, &c); msg != "" {
			t.Fatal(msg)
		}
		exp, err := time.Parse(time.RFC3339, c.ExpiresAt)
		if c.Token != "az-devops-lab-token" || c.Scheme != "bearer" || err != nil || time.Until(exp) < 50*time.Minute {
			t.Fatalf("%s: %+v", host, c)
		}
	}
	for _, host := range []string{"github.com", "a.b.visualstudio.com", "evilvisualstudio.com"} {
		if msg := rpcRaw(t, conn, 5, callGitCredential, map[string]string{"host": host}, nil); msg == "" {
			t.Fatalf("token given for %s", host)
		}
	}

	st = rpcStatus(t, conn, 6, "logout")
	if st.State != "signedOut" {
		t.Fatalf("logout state %s", st.State)
	}
	if msg := rpcRaw(t, conn, 7, callGitHosts, nil, &hosts); msg != "" || hosts.SignedIn || len(hosts.Hosts) != 2 {
		t.Fatalf("signed out still serves %+v %s", hosts, msg)
	}
}

// rpcRaw makes one call; it returns the error message, or "" on success.
func rpcRaw(t *testing.T, conn net.Conn, id int, method string, params, out any) string {
	t.Helper()
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	raw, _ := json.Marshal(req)
	if _, err := conn.Write(append(raw, '\n')); err != nil {
		t.Fatal(err)
	}
	line := readLine(t, conn)
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("%s reply %s: %v", method, line, err)
	}
	if resp.Error != nil {
		return resp.Error.Message
	}
	if out != nil {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			t.Fatal(err)
		}
	}
	return ""
}

func TestSIGTERMExits(t *testing.T) {
	bin := buildCLI(t)
	dir := t.TempDir()
	control := filepath.Join(dir, "c.sock")
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"CV_VAULT=prod",
		"CV_CONTROL_SOCKET="+control,
		"AZURE_CONFIG_DIR="+filepath.Join(dir, "azure"),
	)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitFile(t, control)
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

type scriptRunner struct {
	mu sync.Mutex
}

func (s *scriptRunner) Run(ctx context.Context, bin string, args, env []string, stdin []byte) (Result, error) {
	return Result{Stdout: []byte(`{"azure-cli":"2.94.1"}`)}, nil
}

func (s *scriptRunner) Start(ctx context.Context, bin string, args, env []string, stdin []byte) (Process, error) {
	return nil, fmt.Errorf("script runner: start not used")
}

func rpcStatus(t *testing.T, conn net.Conn, id int, method string) Status {
	t.Helper()
	if _, err := fmt.Fprintf(conn, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":%q}\n", id, method); err != nil {
		t.Fatal(err)
	}
	line := readLine(t, conn)
	var resp struct {
		Result Status    `json:"result"`
		Error  *rpcError `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("%s reply %s: %v", method, line, err)
	}
	if resp.Error != nil {
		t.Fatalf("%s error %+v", method, resp.Error)
	}
	return resp.Result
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

// loginNotes counts loginChanged notifications readLine skipped.
var loginNotes atomic.Int32

// readLine returns the next reply line. It reads byte by byte so two lines
// that arrive together are not lost, and it skips (and counts) the
// daemon's loginChanged notifications.
func readLine(t *testing.T, conn net.Conn) []byte {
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
		if bytes.Contains(line, []byte(`"method":"loginChanged"`)) {
			loginNotes.Add(1)
			continue
		}
		return line
	}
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

func buildStandin(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "azstandin")
	cmd := exec.Command("go", "build", "-trimpath", "-o", bin, "./azstandin")
	cmd.Dir = moduleRoot(t)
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

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o755)
}
