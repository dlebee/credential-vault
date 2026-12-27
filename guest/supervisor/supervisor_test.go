package supervisor

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestNextBackoff(t *testing.T) {
	max := 30 * time.Second
	got := make([]time.Duration, 0, 12)
	cur := 200 * time.Millisecond
	for i := 0; i < 12; i++ {
		got = append(got, cur)
		cur = nextBackoff(cur, max)
	}
	want := []time.Duration{
		200 * time.Millisecond,
		400 * time.Millisecond,
		800 * time.Millisecond,
		1600 * time.Millisecond,
		3200 * time.Millisecond,
		6400 * time.Millisecond,
		12800 * time.Millisecond,
		25600 * time.Millisecond,
		30 * time.Second,
		30 * time.Second,
		30 * time.Second,
		30 * time.Second,
	}
	if len(got) != len(want) {
		t.Fatalf("len %d", len(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("step %d = %s, want %s", i, got[i], want[i])
		}
	}
	if nextBackoff(0, max) != max {
		t.Fatal("zero cur")
	}
	if nextBackoff(max, max) != max {
		t.Fatal("at cap")
	}
}

func TestChannelVar(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{name: "api", want: "CV_CHANNEL_API_SOCKET"},
		{name: "git-http", want: "CV_CHANNEL_GIT_HTTP_SOCKET"},
		{name: "a", want: "CV_CHANNEL_A_SOCKET"},
		{name: "a1", want: "CV_CHANNEL_A1_SOCKET"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := channelVar(tt.name); got != tt.want {
				t.Fatalf("got %s", got)
			}
		})
	}
}

func TestReadCappedLine(t *testing.T) {
	long := strings.Repeat("x", 20)
	in := "hello\r\n" + long + "\n" + "tail"
	r := bufio.NewReader(strings.NewReader(in))
	tests := []struct {
		name    string
		max     int
		want    string
		wantErr bool
	}{
		{name: "crlf", max: 80, want: "hello"},
		{name: "cut", max: 4, want: "xxxx"},
		{name: "tail", max: 80, want: "tail", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readCappedLine(r, tt.max)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err %v", err)
			}
			if got != tt.want {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestNewRejects(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{name: "vault", cfg: Config{Vault: "Bad", Dir: dir}, want: "vault"},
		{name: "dir", cfg: Config{Vault: "prod", Dir: "rel"}, want: "absolute"},
		{name: "data", cfg: Config{Vault: "prod", Dir: dir, DataDir: "rel"}, want: "data"},
		{name: "backoff", cfg: Config{Vault: "prod", Dir: dir, BaseBackoff: -1}, want: "negative"},
		{name: "kill", cfg: Config{Vault: "prod", Dir: dir, KillWait: -1}, want: "negative"},
		{name: "listen", cfg: Config{Vault: "prod", Dir: dir, ListenWait: -1}, want: "negative"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.cfg)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestStartRejects(t *testing.T) {
	dir := t.TempDir()
	bin := os.Args[0]
	tests := []struct {
		name  string
		specs []Daemon
		want  string
	}{
		{
			name:  "plugin",
			specs: []Daemon{{Plugin: "Bad", Name: "d", Path: bin}},
			want:  "plugin",
		},
		{
			name:  "daemon",
			specs: []Daemon{{Plugin: "p", Name: "Bad", Path: bin}},
			want:  "daemon",
		},
		{
			name:  "path",
			specs: []Daemon{{Plugin: "p", Name: "d", Path: "echo"}},
			want:  "absolute",
		},
		{
			name:  "missing",
			specs: []Daemon{{Plugin: "p", Name: "d", Path: filepath.Join(dir, "missing")}},
			want:  "missing",
		},
		{
			name:  "channel",
			specs: []Daemon{{Plugin: "p", Name: "d", Path: bin, Channels: []string{"Bad"}}},
			want:  "channel",
		},
		{
			name:  "dup channel",
			specs: []Daemon{{Plugin: "p", Name: "d", Path: bin, Channels: []string{"api", "api"}}},
			want:  "duplicate channel",
		},
		{
			name: "dup daemon",
			specs: []Daemon{
				{Plugin: "p", Name: "d", Path: bin},
				{Plugin: "p", Name: "d", Path: bin},
			},
			want: "duplicate daemon",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sup := newTestSup(t, dir, Config{})
			err := sup.Start(context.Background(), tt.specs)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestStartOnce(t *testing.T) {
	sup := newTestSup(t, t.TempDir(), Config{})
	if err := sup.Start(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := sup.Start(context.Background(), nil); err == nil {
		t.Fatal("second start succeeded")
	}
	if _, _, err := sup.Subscribe("missing"); !errors.Is(err, ErrUnknownPlugin) {
		t.Fatalf("subscribe: %v", err)
	}
}

func TestDaemonEnv(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	envFile := filepath.Join(dir, "env")
	sup := newTestSup(t, dir, Config{})
	spec := Daemon{
		Plugin:   "hello",
		Name:     "hellod",
		Path:     os.Args[0],
		Args:     []string{"--cv-daemon", "--id=hellod", "--ready=" + ready, "--env-file=" + envFile},
		Channels: []string{"api", "git-http"},
	}
	if err := sup.Start(context.Background(), []Daemon{spec}); err != nil {
		t.Fatal(err)
	}
	waitReady(t, ready)
	body, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, line := range strings.Split(string(body), "\n") {
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("env line %q", line)
		}
		got[k] = v
	}
	if got["CV_VAULT"] != "prod" {
		t.Fatalf("vault %q", got["CV_VAULT"])
	}
	wantProxy, err := sup.ProxyURL("hello", "hellod")
	if err != nil {
		t.Fatal(err)
	}
	if got["HTTPS_PROXY"] != wantProxy {
		t.Fatalf("proxy %q, want %q", got["HTTPS_PROXY"], wantProxy)
	}
	if strings.Contains(got["HTTPS_PROXY"], "@") {
		t.Fatalf("proxy still carries identity: %q", got["HTTPS_PROXY"])
	}
	if !strings.HasPrefix(got["HTTPS_PROXY"], "http://127.0.0.1:") {
		t.Fatalf("proxy %q is not a loopback port", got["HTTPS_PROXY"])
	}
	if _, ok := got["HTTP_PROXY"]; ok {
		t.Fatal("HTTP_PROXY was set")
	}
	if path := os.Getenv("PATH"); path != "" && got["PATH"] != path {
		t.Fatalf("PATH %q", got["PATH"])
	}
	wantSock := map[string]bool{
		"CV_CONTROL_SOCKET":          true,
		"CV_CHANNEL_API_SOCKET":      true,
		"CV_CHANNEL_GIT_HTTP_SOCKET": true,
	}
	if _, ok := got["CV_GH_TOKEN_SOCKET"]; ok {
		t.Fatal("daemons get no GitHub token socket: Git asks GitHub CLI through the integration")
	}
	dataDir := got["CV_DATA_DIR"]
	if dataDir == "" {
		t.Fatal("missing CV_DATA_DIR")
	}
	st, err := os.Stat(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.IsDir() {
		t.Fatalf("CV_DATA_DIR %s is not a directory", dataDir)
	}
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("CV_DATA_DIR mode %o", st.Mode().Perm())
	}
	wantData := filepath.Join(dir, "data", "hello", "hellod")
	if dataDir != wantData {
		t.Fatalf("CV_DATA_DIR %s, want %s", dataDir, wantData)
	}
	for k, v := range got {
		if !strings.HasPrefix(k, "CV_") || k == "CV_VAULT" || k == "CV_DATA_DIR" || k == "CV_HELLO_TEST_SECRET_OUT" {
			continue
		}
		if !wantSock[k] {
			t.Fatalf("unexpected %s=%s", k, v)
		}
		st, err := os.Stat(v)
		if err != nil {
			t.Fatalf("stat %s: %v", k, err)
		}
		if st.Mode()&os.ModeSocket == 0 {
			t.Fatalf("%s is not a socket", k)
		}
	}
	for k := range wantSock {
		if got[k] == "" {
			t.Fatalf("missing %s", k)
		}
	}
	ctrl, err := sup.ControlSocket("hello", "hellod")
	if err != nil || ctrl != got["CV_CONTROL_SOCKET"] {
		t.Fatalf("control socket %s %v", ctrl, err)
	}
}

func TestDataDirKeptAndRemoved(t *testing.T) {
	root := t.TempDir()
	dataRoot := filepath.Join(root, "vault-data")
	runDir := filepath.Join(root, "run")
	ready := filepath.Join(root, "ready")
	start := func() *Supervisor {
		t.Helper()
		_ = os.Remove(ready)
		sup := newTestSup(t, runDir, Config{DataDir: dataRoot})
		err := sup.Start(context.Background(), []Daemon{{
			Plugin: "hello",
			Name:   "hellod",
			Path:   os.Args[0],
			Args:   []string{"--cv-daemon", "--id=hellod", "--ready=" + ready},
		}})
		if err != nil {
			t.Fatal(err)
		}
		waitReady(t, ready)
		return sup
	}

	sup := start()
	dataDir := filepath.Join(dataRoot, "hello", "hellod")
	marker := filepath.Join(dataDir, "state")
	if err := os.WriteFile(marker, []byte("kept\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := waitRunning(t, sup, "hello", "hellod")
	if err := syscall.Kill(first.PID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := waitRunning(t, sup, "hello", "hellod")
		if st.PID != first.PID {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("data lost across daemon restart: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	if err := sup.Shutdown(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("data lost across supervisor restart: %v", err)
	}

	sup = start()
	if body, err := os.ReadFile(marker); err != nil || string(body) != "kept\n" {
		t.Fatalf("data after unlock %q %v", body, err)
	}
	if err := sup.StopPlugin("hello"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dataRoot, "hello")); err != nil {
		t.Fatalf("StopPlugin must keep plugin data: %v", err)
	}
	if err := sup.RemovePlugin("hello"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dataRoot, "hello")); !os.IsNotExist(err) {
		t.Fatalf("plugin data still present after RemovePlugin: %v", err)
	}
}

func TestLogsBounded(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	sup := newTestSup(t, dir, Config{LogLines: 5})
	err := sup.Start(context.Background(), []Daemon{{
		Plugin: "p",
		Name:   "d",
		Path:   os.Args[0],
		Args:   []string{"--cv-daemon", "--print=20", "--ready=" + ready},
	}})
	if err != nil {
		t.Fatal(err)
	}
	waitReady(t, ready)
	var lines []LogLine
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		lines, err = sup.Logs("p", "d")
		if err != nil {
			t.Fatal(err)
		}
		if len(lines) == 5 && lines[4].Text == "out 19" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(lines) != 5 || lines[4].Text != "out 19" {
		t.Fatalf("logs %+v", lines)
	}
	for i, line := range lines {
		want := "out " + itoa(15+i)
		if line.Text != want || line.Stream != "stdout" {
			t.Fatalf("line %d %+v", i, line)
		}
	}
}

func TestStderrLine(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	sup := newTestSup(t, dir, Config{})
	err := sup.Start(context.Background(), []Daemon{{
		Plugin: "p",
		Name:   "d",
		Path:   os.Args[0],
		Args:   []string{"--cv-daemon", "--stderr", "--ready=" + ready},
	}})
	if err != nil {
		t.Fatal(err)
	}
	waitReady(t, ready)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		lines, err := sup.Logs("p", "d")
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range lines {
			if line.Stream == "stderr" && line.Text == "err 0" {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("stderr line not captured")
}

func TestRestartBackoff(t *testing.T) {
	dir := t.TempDir()
	sleeps := make(chan time.Duration, 1)
	release := make(chan struct{})
	sup := newTestSup(t, dir, Config{
		Sleep: func(ctx context.Context, d time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case sleeps <- d:
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-release:
				return nil
			}
		},
	})
	err := sup.Start(context.Background(), []Daemon{{
		Plugin: "p",
		Name:   "d",
		Path:   os.Args[0],
		Args:   []string{"--cv-daemon", "--exit"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{
		200 * time.Millisecond,
		400 * time.Millisecond,
		800 * time.Millisecond,
	}
	for i, w := range want {
		select {
		case got := <-sleeps:
			if got != w {
				t.Fatalf("sleep %d = %s, want %s", i, got, w)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout waiting for sleep %d", i)
		}
		if i == 0 {
			st := sup.Status()
			if len(st) != 1 || st[0].Restarts < 1 || st[0].Running {
				t.Fatalf("status %+v", st)
			}
		}
		if i < len(want)-1 {
			release <- struct{}{}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sup.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case d := <-sleeps:
		t.Fatalf("restarted after shutdown: %s", d)
	case <-time.After(30 * time.Millisecond):
	}
}

func TestShutdownKills(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	sigFile := filepath.Join(dir, "sig")
	sup := newTestSup(t, dir, Config{KillWait: 80 * time.Millisecond})
	err := sup.Start(context.Background(), []Daemon{{
		Plugin: "p",
		Name:   "d",
		Path:   os.Args[0],
		Args:   []string{"--cv-daemon", "--ignore-term", "--signals=" + sigFile, "--ready=" + ready},
	}})
	if err != nil {
		t.Fatal(err)
	}
	waitReady(t, ready)
	st := waitRunning(t, sup, "p", "d")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sup.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(st.PID, 0); err == nil {
		t.Fatal("process still running")
	}
	body, err := os.ReadFile(sigFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "term") {
		t.Fatalf("signals %q", body)
	}
	after := sup.Status()
	if len(after) != 1 || after[0].Running || after[0].PID != 0 {
		t.Fatalf("status %+v", after)
	}
}

func TestNotConnected(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	sup := newTestSup(t, dir, Config{})
	err := sup.Start(context.Background(), []Daemon{{
		Plugin: "hello",
		Name:   "hellod",
		Path:   os.Args[0],
		Args:   []string{"--cv-daemon", "--id=hellod", "--ready=" + ready},
	}})
	if err != nil {
		t.Fatal(err)
	}
	waitReady(t, ready)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sup.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	err = sup.Send("hello", "hellod", []byte(`{"jsonrpc":"2.0","id":1,"method":"status"}`))
	if !errors.Is(err, ErrNotConnected) {
		t.Fatalf("got %v", err)
	}
	if _, err := sup.ChannelSocket("hello", "hellod", "nope"); !errors.Is(err, ErrUnknownChannel) {
		t.Fatalf("channel: %v", err)
	}
	if err := sup.Send("other", "hellod", []byte(`{}`)); !errors.Is(err, ErrUnknownPlugin) {
		t.Fatalf("plugin: %v", err)
	}
}

func TestNeverListens(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	sup := newTestSup(t, dir, Config{ListenWait: 300 * time.Millisecond})
	done := make(chan error, 1)
	go func() {
		done <- sup.Start(context.Background(), []Daemon{{
			Plugin: "hello",
			Name:   "hellod",
			Path:   os.Args[0],
			Args:   []string{"--cv-daemon", "--no-control", "--ready=" + ready},
		}})
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "did not listen") {
			t.Fatalf("got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start hung waiting for a daemon that never listens")
	}
}

func TestControlRoundTrip(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	sup := newTestSup(t, dir, Config{})
	err := sup.Start(context.Background(), []Daemon{{
		Plugin: "hello",
		Name:   "hellod",
		Path:   os.Args[0],
		Args:   []string{"--cv-daemon", "--id=hellod", "--ready=" + ready},
	}})
	if err != nil {
		t.Fatal(err)
	}
	waitReady(t, ready)
	msgs, cancel, err := sup.Subscribe("hello")
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	if err := sup.Send("hello", "hellod", []byte(`{"jsonrpc":"2.0","id":1,"method":"status"}`)); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-msgs:
		if got.Daemon != "hellod" || !strings.Contains(string(got.Msg), `"pong":true`) {
			t.Fatalf("reply %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no control reply")
	}
}

func TestReconnectAfterRestart(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	sup := newTestSup(t, dir, Config{})
	err := sup.Start(context.Background(), []Daemon{{
		Plugin: "hello",
		Name:   "hellod",
		Path:   os.Args[0],
		Args:   []string{"--cv-daemon", "--id=hellod", "--ready=" + ready},
	}})
	if err != nil {
		t.Fatal(err)
	}
	waitReady(t, ready)
	first := waitRunning(t, sup, "hello", "hellod")
	msgs, cancel, err := sup.Subscribe("hello")
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	if err := sup.Send("hello", "hellod", []byte(`{"jsonrpc":"2.0","id":1,"method":"status"}`)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-msgs:
	case <-time.After(3 * time.Second):
		t.Fatal("no reply before restart")
	}
	if err := syscall.Kill(first.PID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	var second DaemonStatus
	for time.Now().Before(deadline) {
		st := waitRunning(t, sup, "hello", "hellod")
		if st.PID != first.PID {
			second = st
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if second.PID == 0 || second.PID == first.PID {
		t.Fatalf("daemon did not restart: first %d status %+v", first.PID, sup.Status())
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := sup.Send("hello", "hellod", []byte(`{"jsonrpc":"2.0","id":2,"method":"status"}`)); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := sup.Send("hello", "hellod", []byte(`{"jsonrpc":"2.0","id":2,"method":"status"}`)); err != nil {
		t.Fatalf("send after restart: %v", err)
	}
	select {
	case got := <-msgs:
		if got.Daemon != "hellod" || !strings.Contains(string(got.Msg), `"id":2`) {
			t.Fatalf("reply %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no control reply after restart")
	}
}

func newTestSup(t *testing.T, dir string, cfg Config) *Supervisor {
	t.Helper()
	if len(dir) > 96 {
		t.Fatalf("temp dir too long (%d): %s", len(dir), dir)
	}
	cfg.Vault = "prod"
	cfg.Dir = dir
	if cfg.KillWait == 0 {
		cfg.KillWait = 50 * time.Millisecond
	}
	if cfg.ListenWait == 0 {
		cfg.ListenWait = 2 * time.Second
	}
	sup, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := sup.Shutdown(ctx); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})
	return sup
}

func waitReady(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st, err := os.Stat(path)
		if err == nil && st.Size() > 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("daemon not ready: %s", path)
}

func waitRunning(t *testing.T, sup *Supervisor, plugin, name string) DaemonStatus {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, st := range sup.Status() {
			if st.Plugin == plugin && st.Name == name && st.Running && st.PID > 0 {
				return st
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s/%s not running: %+v", plugin, name, sup.Status())
	return DaemonStatus{}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// A daemon's PATH is the configured one, whatever the supervisor's own
// PATH is: the vault's init keeps the tools folder off its own PATH and
// still gives it to the daemons.
func TestDaemonPathIsConfigured(t *testing.T) {
	t.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	env := buildEnv("prod", "http://127.0.0.1:1", "/run/c", "/data", "/root", "/root/.cv/tools:/usr/bin:/bin", nil)
	if !slices.Contains(env, "PATH=/root/.cv/tools:/usr/bin:/bin") {
		t.Fatalf("env %q", env)
	}
	env = buildEnv("prod", "http://127.0.0.1:1", "/run/c", "/data", "/root", "", nil)
	if !slices.Contains(env, "PATH=/usr/sbin:/usr/bin:/sbin:/bin") {
		t.Fatalf("without a configured path: %q", env)
	}
	if _, err := New(Config{Vault: "prod", Dir: t.TempDir(), Path: "/bin\n/evil"}); err == nil {
		t.Fatal("a path with a line break was accepted")
	}
}
