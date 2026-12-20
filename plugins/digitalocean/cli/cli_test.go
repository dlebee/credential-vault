package main

import (
	"bufio"
	"bytes"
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
	data := t.TempDir()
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
				"CV_DATA_DIR":       data,
			},
		},
		{name: "missing vault", env: map[string]string{"CV_CONTROL_SOCKET": "c", "CV_DATA_DIR": data}, wantErr: "CV_VAULT"},
		{name: "missing control", env: map[string]string{"CV_VAULT": "prod", "CV_DATA_DIR": data}, wantErr: "CV_CONTROL_SOCKET"},
		{name: "missing data", env: map[string]string{"CV_VAULT": "prod", "CV_CONTROL_SOCKET": "c"}, wantErr: "CV_DATA_DIR"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := configFromEnv(func(k string) string { return tc.env[k] })
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if cfg == nil || cfg.DataDir != data {
					t.Fatalf("data %+v", cfg)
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
	data := pluginData(t)
	cfg := &config{
		Vault:   "prod",
		DataDir: data,
		Doctl:   buildStandin(t),
		Runner:  execRunner{Timeout: 5 * time.Second},
	}
	t.Setenv("CV_DOCTL_CANNED", "1")
	t.Setenv("HOME", data)
	t.Setenv("XDG_CONFIG_HOME", data)

	cases := []struct {
		name     string
		line     string
		wantNil  bool
		wantCode int
		check    func(*testing.T, []byte)
	}{
		{
			name: "status signed out",
			line: `{"jsonrpc":"2.0","id":1,"method":"status"}`,
			check: func(t *testing.T, got []byte) {
				st := decodeStatus(t, got)
				if st.SignedIn {
					t.Fatalf("signed in: %+v", st)
				}
				if st.DoctlVersion != "2.62.0" || st.DoctlState != "installed" {
					t.Fatalf("tool %+v", st)
				}
			},
		},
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
			if tc.wantCode != 0 {
				var resp rpcResponse
				if err := json.Unmarshal(got, &resp); err != nil {
					t.Fatalf("reply %s: %v", got, err)
				}
				if resp.Error == nil || resp.Error.Code != tc.wantCode {
					t.Fatalf("error %+v, want code %d", resp.Error, tc.wantCode)
				}
				return
			}
			tc.check(t, got)
		})
	}
}

func TestAuthInitAccountClustersAndSignOut(t *testing.T) {
	standin := buildStandin(t)
	cfg, cancel, errc := startDaemon(t, standin, true)
	defer stopDaemon(t, cancel, errc)

	secret := []byte("s3cret-do-token")
	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	deliverSecret(t, cfg.SecretSocket, secret)
	st := waitStatus(t, conn, func(st Status) bool { return st.SignedIn && !st.SigningIn })
	if st.Email != "lab@example.com" || st.Team != "Lab" {
		t.Fatalf("status %+v", st)
	}
	if len(st.Clusters) != 1 || st.Clusters[0].Name != "doks-lab" || st.Clusters[0].Region != "nyc1" || st.Clusters[0].Version != "1.30.2" {
		t.Fatalf("clusters %+v", st.Clusters)
	}
	if bytes.Contains(mustJSON(t, st), secret) {
		t.Fatal("token appeared in status")
	}

	if _, err := fmt.Fprintf(conn, "%s\n", `{"jsonrpc":"2.0","id":2,"method":"signOut"}`); err != nil {
		t.Fatal(err)
	}
	line := readReply(t, conn)
	var out struct {
		Error *rpcError `json:"error"`
	}
	if err := json.Unmarshal(line, &out); err != nil {
		t.Fatal(err)
	}
	if out.Error != nil {
		t.Fatalf("signOut %+v", out.Error)
	}
	st = waitStatus(t, conn, func(st Status) bool { return !st.SignedIn })
	if st.SignedIn {
		t.Fatalf("still signed in: %+v", st)
	}
}

func TestBadTokenSignInError(t *testing.T) {
	standin := buildStandin(t)
	cfg, cancel, errc := startDaemon(t, standin, true)
	defer stopDaemon(t, cancel, errc)

	token := []byte("rejected-token")
	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	deliverSecret(t, cfg.SecretSocket, token)
	st := waitStatus(t, conn, func(st Status) bool { return st.SignInError != "" && !st.SigningIn })
	if st.SignedIn {
		t.Fatalf("signed in with bad token: %+v", st)
	}
	if st.SignInError != errRejectedToken {
		t.Fatalf("signInError %q", st.SignInError)
	}
	if strings.Contains(st.SignInError, string(token)) || bytes.Contains(mustJSON(t, st), token) {
		t.Fatal("token appeared in status")
	}
	if _, err := os.Stat(cfg.configPath()); !os.IsNotExist(err) {
		t.Fatal("rejected token left a config file")
	}
}

func TestKubeBadgeFromKubernetesStore(t *testing.T) {
	standin := buildStandin(t)
	cfg, cancel, errc := startDaemon(t, standin, true)
	defer stopDaemon(t, cancel, errc)

	root := filepath.Dir(filepath.Dir(cfg.DataDir))
	kubeDir := filepath.Join(root, "kubernetes", "kubed")
	if err := os.MkdirAll(kubeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	doc := []byte(`{"clusters":[{"name":"doks-lab","where":"DigitalOcean · nyc1","version":"1.30.2"}]}` + "\n")
	if err := os.WriteFile(filepath.Join(kubeDir, "clusters.json"), doc, 0o600); err != nil {
		t.Fatal(err)
	}

	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	deliverSecret(t, cfg.SecretSocket, []byte("s3cret-do-token"))
	st := waitStatus(t, conn, func(st Status) bool { return st.SignedIn && !st.SigningIn })
	if len(st.Clusters) != 1 || !st.Clusters[0].Added {
		t.Fatalf("badge %+v", st.Clusters)
	}
}

func TestPipedAuthInitRefused(t *testing.T) {
	standin := buildStandin(t)
	home := t.TempDir()
	token := "unique-token-value-xyz"
	cmd := exec.Command(standin, "auth", "init")
	cmd.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+home, "CV_DOCTL_CANNED=1")
	cmd.Stdin = strings.NewReader(token + "\n")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("piped auth init succeeded: %s", out)
	}
	if !bytes.Contains(out, []byte("unknown terminal")) {
		t.Fatalf("output %s", out)
	}
	if bytes.Contains(out, []byte(token)) {
		t.Fatalf("stand-in echoed the token: %s", out)
	}
}

func TestOutputCap(t *testing.T) {
	r := execRunner{Timeout: 2 * time.Second, MaxOut: 8}
	_, err := r.Run(context.Background(), "echo", []string{"abcdefghijklmnop"}, os.Environ(), nil)
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("err=%v", err)
	}
}

func TestSIGTERMExits(t *testing.T) {
	bin := buildCLI(t)
	dir := shortTemp(t)
	control := filepath.Join(dir, "c.sock")
	secret := filepath.Join(dir, "s.sock")
	data := filepath.Join(dir, "digitalocean", "cli")

	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"CV_VAULT=prod",
		"CV_CONTROL_SOCKET="+control,
		"CV_CHANNEL_SECRET_SOCKET="+secret,
		"CV_DATA_DIR="+data,
		"CV_DOCTL="+buildStandin(t),
		"CV_DOCTL_CANNED=1",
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

func TestParseAccountAndClusters(t *testing.T) {
	t.Parallel()
	info, err := parseAccount([]byte(`[{"email":"lab@example.com","team":{"name":"Lab"}}]`))
	if err != nil || info.Email != "lab@example.com" || info.Team != "Lab" {
		t.Fatalf("account %+v %v", info, err)
	}
	clusters, err := parseClusters([]byte(`[{"name":"doks-lab","region":{"slug":"nyc1"},"version":"1.30.2"}]`))
	if err != nil || len(clusters) != 1 || clusters[0].Region != "nyc1" {
		t.Fatalf("clusters %+v %v", clusters, err)
	}
}

type recordedCall struct {
	Name  string
	Args  []string
	Env   []string
	Stdin []byte
}

type fakeRunner struct {
	mu    sync.Mutex
	calls []recordedCall
	fn    func(name string, args []string, env []string, stdin []byte) (Result, error)
}

func (f *fakeRunner) Run(_ context.Context, name string, args []string, env []string, stdin []byte) (Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, recordedCall{
		Name:  name,
		Args:  append([]string{}, args...),
		Env:   append([]string{}, env...),
		Stdin: append([]byte{}, stdin...),
	})
	f.mu.Unlock()
	if f.fn != nil {
		return f.fn(name, args, env, stdin)
	}
	return Result{}, nil
}

func TestAuthInitWritesConfigNotArgv(t *testing.T) {
	data := pluginData(t)
	token := []byte("from-ask-secret")
	fr := &fakeRunner{fn: func(name string, args []string, env []string, stdin []byte) (Result, error) {
		if name == "doctl" && len(args) >= 2 && args[0] == "account" && args[1] == "get" {
			return Result{Stdout: []byte(`[{"email":"lab@example.com","team":{"name":"Lab"}}]`)}, nil
		}
		return Result{ExitCode: 1, Stderr: []byte("unexpected")}, nil
	}}
	cfg := &config{DataDir: data, Doctl: "doctl", Runner: fr}
	if err := cfg.authInit(context.Background(), append([]byte{}, token...)); err != nil {
		t.Fatal(err)
	}
	path := cfg.configPath()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, token) {
		t.Fatalf("config %s", body)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dir.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o", dir.Mode().Perm())
	}
	fr.mu.Lock()
	defer fr.mu.Unlock()
	for _, call := range fr.calls {
		if call.Name == "doctl" && len(call.Args) >= 2 && call.Args[0] == "auth" && call.Args[1] == "init" {
			t.Fatal("auth init was called")
		}
		joined := call.Name + " " + strings.Join(call.Args, " ") + " " + strings.Join(call.Env, " ") + " " + string(call.Stdin)
		if strings.Contains(joined, string(token)) {
			t.Fatalf("token in runner call %+v", call)
		}
	}
}

func TestAuthInitRemovesConfigOnReject(t *testing.T) {
	data := pluginData(t)
	token := []byte("rejected-token")
	fr := &fakeRunner{fn: func(name string, args []string, env []string, stdin []byte) (Result, error) {
		return Result{ExitCode: 1, Stderr: []byte("Unable to authenticate you.")}, nil
	}}
	cfg := &config{DataDir: data, Doctl: "doctl", Runner: fr}
	err := cfg.authInit(context.Background(), append([]byte{}, token...))
	if err == nil || err.Error() != errRejectedToken {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(err.Error(), string(token)) {
		t.Fatal("token in error")
	}
	if _, err := os.Stat(cfg.configPath()); !os.IsNotExist(err) {
		t.Fatal("config kept after reject")
	}
}

func startDaemon(t *testing.T, standin string, canned bool) (*config, context.CancelFunc, <-chan error) {
	t.Helper()
	root := shortTemp(t)
	data := filepath.Join(root, "digitalocean", "cli")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if canned {
		t.Setenv("CV_DOCTL_CANNED", "1")
	}
	cfg := &config{
		Vault:         "prod",
		ControlSocket: filepath.Join(root, "c.sock"),
		SecretSocket:  filepath.Join(root, "s.sock"),
		DataDir:       data,
		Doctl:         standin,
		Runner:        execRunner{Timeout: 5 * time.Second},
		conns:         map[*controlConn]struct{}{},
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

func waitStatus(t *testing.T, conn net.Conn, ok func(Status) bool) Status {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	var last Status
	id := 10
	for time.Now().Before(deadline) {
		last = rpcStatus(t, conn, id)
		id++
		if ok(last) {
			return last
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("status did not settle: %+v", last)
	return last
}

func rpcStatus(t *testing.T, conn net.Conn, id int) Status {
	t.Helper()
	if _, err := fmt.Fprintf(conn, `{"jsonrpc":"2.0","id":%d,"method":"status"}`+"\n", id); err != nil {
		t.Fatal(err)
	}
	return decodeStatus(t, readReply(t, conn))
}

func readReply(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		line := readLine(t, conn)
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.Unmarshal(line, &msg); err != nil {
			t.Fatalf("reply %s: %v", line, err)
		}
		if msg.Method != "" && len(msg.ID) == 0 {
			continue
		}
		return line
	}
	t.Fatal("timed out waiting for rpc reply")
	return nil
}

func decodeStatus(t *testing.T, line []byte) Status {
	t.Helper()
	var resp struct {
		Result Status    `json:"result"`
		Error  *rpcError `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("status reply %s: %v", line, err)
	}
	if resp.Error != nil {
		t.Fatalf("status error %+v", resp.Error)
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

func readLine(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func buildStandin(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "doctl")
	cmd := exec.Command("go", "build", "-trimpath", "-o", bin, ".")
	cmd.Dir = filepath.Join(moduleRoot(t), "doctlstandin")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build stand-in: %v\n%s", err, out)
	}
	return bin
}

func buildCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "cli")
	cmd := exec.Command("go", "build", "-trimpath", "-tags", "fakes", "-o", bin, ".")
	cmd.Dir = "."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build cli: %v\n%s", err, out)
	}
	return bin
}

func pluginData(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "digitalocean", "cli")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func shortTemp(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "cvdo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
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

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
