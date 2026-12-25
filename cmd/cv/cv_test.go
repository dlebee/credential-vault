package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/spec/wire"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/appsock"
)

type fakeApp struct {
	mu        sync.Mutex
	token     string
	agentSock string
	agentErr  error
	status    appsock.Status
	gotKey    string
	shellErr  error
	gotShell  string
}

func (f *fakeApp) MCP(ctx context.Context, token string, stream io.ReadWriteCloser) error {
	f.mu.Lock()
	want := f.token
	f.mu.Unlock()
	br := bufio.NewReader(stream)
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			reply := mcpReply(bytes.TrimSpace(line), token, want)
			if reply != nil {
				if _, werr := stream.Write(append(reply, '\n')); werr != nil {
					return werr
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func mcpReply(line []byte, got, want string) []byte {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if json.Unmarshal(line, &m) != nil {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
		return b
	}
	if len(m.ID) == 0 {
		return nil
	}
	if want != "" && got != want {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32001, "message": "not paired"}})
		return b
	}
	switch m.Method {
	case "initialize":
		b, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      m.ID,
			"result": map[string]any{
				"protocolVersion": "2025-06-18",
				"serverInfo":      map[string]any{"name": "credential-vault"},
				"capabilities":    map[string]any{},
			},
		})
		return b
	case "tools/call":
		b, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      m.ID,
			"result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": "Claude Desktop"}},
			},
		})
		return b
	default:
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{}})
		return b
	}
}

// Shell is a stand-in: it prints a greeting, echoes typed bytes, and ends
// with code 3 on Ctrl-D, or refuses when shellErr is set.
func (f *fakeApp) Shell(ctx context.Context, vault string, cols, rows int) (func(io.ReadWriter) error, error) {
	f.mu.Lock()
	err := f.shellErr
	f.gotShell = fmt.Sprintf("%s %dx%d", vault, cols, rows)
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return func(stream io.ReadWriter) error {
		_ = wire.WriteShellFrame(stream, wire.ShellData, []byte("hello from "+vault+"\r\n"))
		br := bufio.NewReader(stream)
		for {
			typ, p, err := wire.ReadShellFrame(br)
			if err != nil {
				return err
			}
			if typ == wire.ShellData {
				if bytes.Contains(p, []byte{4}) {
					return wire.WriteShellFrame(stream, wire.ShellExit, []byte{0, 0, 0, 3})
				}
				_ = wire.WriteShellFrame(stream, wire.ShellData, p)
			}
		}
	}, nil
}

func (f *fakeApp) SSHAgentFor(ctx context.Context, publicKey string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gotKey = publicKey
	if f.agentErr != nil {
		return "", f.agentErr
	}
	return f.agentSock, nil
}

func (f *fakeApp) Status(ctx context.Context) (appsock.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, nil
}

// shortBase keeps socket paths short: a Mac's own temporary folder is long.
var shortBase = map[bool]string{false: "/tmp"}[runtime.GOOS == "windows"]

func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(shortBase, "cvh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func startFakeApp(t *testing.T, h *fakeApp) string {
	t.Helper()
	root := shortDir(t)
	run := filepath.Join(root, "run")
	if err := privateDir(run); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(run, "app.sock")
	s, err := appsock.Listen(path, h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	t.Setenv("CV_HOME", root)
	return root
}

func writeToken(t *testing.T, path, tok string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(tok+"\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestLooksLikeSSHKeygen(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"-Y", "sign", "-n", "git", "-f", "key.pub", "buf"}, true},
		{[]string{"-Y", "verify", "-n", "git"}, true},
		{[]string{"ssh-keygen", "-Y", "sign"}, true},
		{[]string{"mcp", "--token-file", "t"}, false},
		{[]string{"status"}, false},
		{[]string{"help"}, false},
		{nil, false},
	}
	for _, tc := range cases {
		if got := looksLikeSSHKeygen(tc.args); got != tc.want {
			t.Errorf("looksLikeSSHKeygen(%q) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestSSHKeygenArgs(t *testing.T) {
	got := sshKeygenArgs([]string{"ssh-keygen", "--vault", "prod", "-Y", "sign", "-n", "git", "-f", "k.pub", "buf"})
	want := []string{"-Y", "sign", "-n", "git", "-f", "k.pub", "buf"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("got %q want %q", got, want)
	}
	if yOperation(got) != "sign" {
		t.Fatalf("op %q", yOperation(got))
	}
	if !needsAgent("sign") || needsAgent("verify") || needsAgent("find-principals") || needsAgent("check-novalidate") {
		t.Fatal("agent needed only for sign")
	}
	if flagValue(got, "-f") != "k.pub" {
		t.Fatalf("-f %q", flagValue(got, "-f"))
	}
}

func TestParseTokenFile(t *testing.T) {
	path, err := parseTokenFile([]string{"--token-file", "/tmp/t.token"})
	if err != nil || path != "/tmp/t.token" {
		t.Fatalf("%q %v", path, err)
	}
	path, err = parseTokenFile([]string{"--token-file=/tmp/t.token"})
	if err != nil || path != "/tmp/t.token" {
		t.Fatalf("%q %v", path, err)
	}
	if _, err := parseTokenFile(nil); err == nil {
		t.Fatal("expected usage error")
	}
	if _, err := parseTokenFile([]string{"--token-file"}); err == nil {
		t.Fatal("expected missing path")
	}
}

func TestReadPairingTokenMode(t *testing.T) {
	dir := shortDir(t)
	path := filepath.Join(dir, "t.token")
	writeToken(t, path, "cvp_abc", 0o600)
	got, err := readPairingToken(path)
	if err != nil || got != "cvp_abc" {
		t.Fatalf("%q %v", got, err)
	}
	if runtime.GOOS == "windows" {
		return // files have no Unix mode; the service's folder is private
	}
	writeToken(t, path, "cvp_abc", 0o644)
	if _, err := readPairingToken(path); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("world-readable token accepted: %v", err)
	}
}

func TestRunUnknownAndHelp(t *testing.T) {
	var out, errw bytes.Buffer
	if code := runIO([]string{"help"}, strings.NewReader(""), &out, &errw); code != 0 {
		t.Fatalf("help exit %d", code)
	}
	if !strings.Contains(out.String(), "cv mcp") {
		t.Fatalf("help: %s", out.String())
	}
	out.Reset()
	errw.Reset()
	if code := runIO([]string{"nope"}, strings.NewReader(""), &out, &errw); code != 2 {
		t.Fatalf("unknown exit %d", code)
	}
}

func TestMCPCopyLoop(t *testing.T) {
	h := &fakeApp{
		token:  "cvp_desktop",
		status: appsock.Status{Version: "test"},
	}
	root := startFakeApp(t, h)
	token := filepath.Join(root, "mcp", "claude-desktop.token")
	writeToken(t, token, "cvp_desktop", 0o600)

	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")
	var out, errw bytes.Buffer
	code := runIO([]string{"mcp", "--token-file", token}, in, &out, &errw)
	if code != 0 {
		t.Fatalf("exit %d stderr %s", code, errw.String())
	}
	if !strings.Contains(out.String(), `"serverInfo"`) || !strings.Contains(out.String(), "credential-vault") {
		t.Fatalf("initialize: %s stderr %s", out.String(), errw.String())
	}
}

func TestMCPAppNotRunning(t *testing.T) {
	root := shortDir(t)
	t.Setenv("CV_HOME", root)
	token := filepath.Join(root, "mcp", "claude-desktop.token")
	writeToken(t, token, "cvp_desktop", 0o600)

	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n")
	var out, errw bytes.Buffer
	code := runIO([]string{"mcp", "--token-file", token}, in, &out, &errw)
	if code != 0 {
		t.Fatalf("exit %d stderr %s", code, errw.String())
	}
	got := out.String()
	if strings.Contains(got, `"serverInfo"`) || strings.Contains(got, `"result"`) {
		t.Fatalf("served without the app: %s", got)
	}
	if strings.Count(got, "open Credential Vault") != 2 {
		t.Fatalf("want two errors saying to open Credential Vault: %s", got)
	}
}

func TestMCPRejectsOpenTokenFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("files have no Unix mode")
	}
	root := shortDir(t)
	t.Setenv("CV_HOME", root)
	token := filepath.Join(root, "t.token")
	writeToken(t, token, "cvp_desktop", 0o644)
	var out, errw bytes.Buffer
	code := runIO([]string{"mcp", "--token-file", token}, strings.NewReader(""), &out, &errw)
	if code != 2 || !strings.Contains(errw.String(), "0600") {
		t.Fatalf("exit %d stderr %s", code, errw.String())
	}
}

func TestStatus(t *testing.T) {
	h := &fakeApp{status: appsock.Status{
		Version: "9.9.9",
		Vaults:  []appsock.Vault{{Name: "prod", State: "open"}},
	}}
	startFakeApp(t, h)
	var out, errw bytes.Buffer
	code := runIO([]string{"status"}, strings.NewReader(""), &out, &errw)
	if code != 0 {
		t.Fatalf("exit %d stderr %s", code, errw.String())
	}
	var st appsock.Status
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Version != "9.9.9" || len(st.Vaults) != 1 || st.Vaults[0].Name != "prod" {
		t.Fatalf("%+v", st)
	}
}

func TestStatusAppNotRunning(t *testing.T) {
	t.Setenv("CV_HOME", shortDir(t))
	var out, errw bytes.Buffer
	code := runIO([]string{"status"}, strings.NewReader(""), &out, &errw)
	if code != 1 || !strings.Contains(errw.String(), "open Credential Vault") {
		t.Fatalf("exit %d stderr %s", code, errw.String())
	}
}

func buildHelper(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(shortDir(t), "cv.exe") // Windows needs the ending, a Mac does not mind
	cmd := exec.Command("go", "build", "-o", bin, "github.com/dlebee/credential-vault/cmd/cv")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build helper: %v\n%s", err, out)
	}
	return bin
}

func requireSSH(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/usr/bin/ssh-keygen"); err != nil {
		t.Skip("/usr/bin/ssh-keygen is missing")
	}
	if _, err := os.Stat("/usr/bin/ssh-agent"); err != nil {
		t.Skip("/usr/bin/ssh-agent is missing")
	}
}

func realGit(t *testing.T) string {
	t.Helper()
	for _, p := range []string{"/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	t.Skip("git is not installed")
	return ""
}

func startSSHAgent(t *testing.T) (sock, pub string) {
	t.Helper()
	dir := shortDir(t)
	sock = filepath.Join(dir, "agent.sock")
	agent := exec.Command("/usr/bin/ssh-agent", "-D", "-a", sock)
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = agent.Process.Kill()
		_, _ = agent.Process.Wait()
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(sock); err != nil {
		t.Fatal("ssh-agent socket did not appear")
	}

	key := filepath.Join(dir, "id_ed25519")
	gen := exec.Command("/usr/bin/ssh-keygen", "-t", "ed25519", "-f", key, "-N", "", "-C", "cv-test", "-q")
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	add := exec.Command("/usr/bin/ssh-add", key)
	add.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	if out, err := add.CombinedOutput(); err != nil {
		t.Fatalf("ssh-add: %v\n%s", err, out)
	}
	b, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return sock, strings.TrimSpace(string(b))
}

func TestSSHKeygenGitCommit(t *testing.T) {
	requireSSH(t)
	gitBin := realGit(t)
	helper := buildHelper(t)
	agentSock, pub := startSSHAgent(t)

	h := &fakeApp{agentSock: agentSock, token: "cvp_x"}
	root := startFakeApp(t, h)

	dir := shortDir(t)
	repo := filepath.Join(dir, "repo")
	if err := os.Mkdir(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "gitconfig")
	cfgText := fmt.Sprintf(`[gpg]
	format = ssh
[gpg "ssh"]
	program = %s
[user]
	name = Lab
	email = lab@example.com
	signingkey = %s
[commit]
	gpgsign = true
`, helper, pub)
	if err := os.WriteFile(cfg, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(dir, "allowed")
	if err := os.WriteFile(allowed, []byte("lab@example.com "+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	env := append(os.Environ(),
		"CV_HOME="+root,
		"GIT_CONFIG_GLOBAL="+cfg,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Lab",
		"GIT_AUTHOR_EMAIL=lab@example.com",
		"GIT_COMMITTER_NAME=Lab",
		"GIT_COMMITTER_EMAIL=lab@example.com",
		"SSH_AUTH_SOCK="+filepath.Join(dir, "no-agent.sock"),
	)
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command(gitBin, args...)
		cmd.Dir = repo
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	runGit("init", "-q")
	runGit("commit", "--allow-empty", "-S", "-m", "signed")

	verify := exec.Command(gitBin, "-c", "gpg.ssh.allowedSignersFile="+allowed, "verify-commit", "HEAD")
	verify.Dir = repo
	verify.Env = env
	if out, err := verify.CombinedOutput(); err != nil {
		t.Fatalf("verify-commit: %v\n%s", err, out)
	}

	h.mu.Lock()
	gotKey := h.gotKey
	h.mu.Unlock()
	if !strings.Contains(gotKey, strings.Fields(pub)[1]) {
		t.Fatalf("app was asked for %q, public key %q", gotKey, pub)
	}
}

func TestSSHKeygenNoVault(t *testing.T) {
	requireSSH(t)
	helper := buildHelper(t)
	h := &fakeApp{agentErr: fmt.Errorf("open the vault that holds this key")}
	root := startFakeApp(t, h)

	dir := shortDir(t)
	pubPath := filepath.Join(dir, "k.pub")
	if err := os.WriteFile(pubPath, []byte("ssh-ed25519 AAAATEST cv-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	buf := filepath.Join(dir, "buf")
	if err := os.WriteFile(buf, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(helper, "-Y", "sign", "-n", "git", "-f", pubPath, buf)
	cmd.Env = append(os.Environ(), "CV_HOME="+root)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected failure, got %s", out)
	}
	if !strings.Contains(string(out), "open the vault that holds this key") {
		t.Fatalf("stderr/stdout: %s", out)
	}
}

func TestSSHKeygenVerifyWithoutApp(t *testing.T) {
	requireSSH(t)
	helper := buildHelper(t)
	agentSock, pub := startSSHAgent(t)
	dir := shortDir(t)
	buf := filepath.Join(dir, "buf")
	if err := os.WriteFile(buf, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "k.pub")
	if err := os.WriteFile(pubPath, []byte(pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sign := exec.Command("/usr/bin/ssh-keygen", "-Y", "sign", "-n", "git", "-f", pubPath, buf)
	sign.Env = append(os.Environ(), "SSH_AUTH_SOCK="+agentSock)
	if out, err := sign.CombinedOutput(); err != nil {
		t.Fatalf("sign: %v\n%s", err, out)
	}
	sig := buf + ".sig"
	allowed := filepath.Join(dir, "allowed")
	if err := os.WriteFile(allowed, []byte("lab@example.com "+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify modes need no agent and no running app.
	t.Setenv("CV_HOME", shortDir(t))
	cmd := exec.Command(helper, "-Y", "verify", "-n", "git", "-f", allowed, "-I", "lab@example.com", "-s", sig)
	cmd.Stdin = strings.NewReader("payload")
	cmd.Env = append(os.Environ(), "CV_HOME="+os.Getenv("CV_HOME"), "SSH_AUTH_SOCK=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("verify: %v\n%s", err, out)
	}

	cmd = exec.Command(helper, "ssh-keygen", "-Y", "check-novalidate", "-n", "git", "-s", sig)
	cmd.Stdin = strings.NewReader("payload")
	cmd.Env = append(os.Environ(), "CV_HOME="+os.Getenv("CV_HOME"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("check-novalidate: %v\n%s", err, out)
	}
}

func releasedMCPBScript(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	path := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "src", "cmd", "cv", "mcpb.go"))
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const start = "const mcpbScript = `"
	s := string(b)
	i := strings.Index(s, start)
	if i < 0 {
		t.Fatalf("mcpbScript not found in %s", path)
	}
	rest := s[i+len(start):]
	j := strings.Index(rest, "`")
	if j < 0 {
		t.Fatal("mcpbScript is not a raw string")
	}
	return rest[:j]
}

func TestDesktopExtensionLauncher(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Mac extension: a shell script")
	}
	helper := buildHelper(t)
	h := &fakeApp{token: "cvp_desktop"}
	root := startFakeApp(t, h)

	if err := os.MkdirAll(filepath.Join(root, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "run", "helper"), []byte(helper+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeToken(t, filepath.Join(root, "mcp", "claude-desktop.token"), "cvp_desktop", 0o600)

	script := filepath.Join(shortDir(t), "credential-vault-mcp")
	if err := os.WriteFile(script, []byte(releasedMCPBScript(t)), 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(script)
	cmd.Env = append(os.Environ(), "CV_HOME="+root)
	cmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"whoami","arguments":{}}}` + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("extension script: %v %s", err, out)
	}
	if !strings.Contains(string(out), `"serverInfo"`) {
		t.Fatalf("initialize: %s", out)
	}
	if !strings.Contains(string(out), "Claude Desktop") {
		t.Fatalf("whoami: %s", out)
	}
}

func TestDesktopExtensionMissingHelper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Mac extension: a shell script")
	}
	root := shortDir(t)
	script := filepath.Join(shortDir(t), "credential-vault-mcp")
	if err := os.WriteFile(script, []byte(releasedMCPBScript(t)), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(script)
	cmd.Env = append(os.Environ(), "CV_HOME="+root)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected failure, got %s", out)
	}
	if !strings.Contains(string(out), "open the credential-vault app") {
		t.Fatalf("%s", out)
	}
}

// cv shell carries typed bytes to the vault and its output back, and ends
// with the shell's exit code.
func TestShell(t *testing.T) {
	h := &fakeApp{}
	startFakeApp(t, h)
	var out, errw bytes.Buffer
	code := runIO([]string{"shell", "prod"}, strings.NewReader("ls -la\x04"), &out, &errw)
	if code != 3 {
		t.Fatalf("exit %d stderr %s", code, errw.String())
	}
	if !strings.Contains(out.String(), "hello from prod") {
		t.Fatalf("output %q", out.String())
	}
	h.mu.Lock()
	got := h.gotShell
	h.mu.Unlock()
	if got != "prod 80x24" {
		t.Fatalf("app saw %q", got)
	}
}

func TestShellRefusedAndUsage(t *testing.T) {
	h := &fakeApp{shellErr: errors.New("shells are turned off for vault prod")}
	startFakeApp(t, h)
	var out, errw bytes.Buffer
	if code := runIO([]string{"shell", "prod"}, strings.NewReader(""), &out, &errw); code != 1 || !strings.Contains(errw.String(), "shells are turned off") {
		t.Fatalf("exit %d stderr %s", code, errw.String())
	}
	for _, args := range [][]string{{"shell"}, {"shell", "Bad Name"}, {"shell", "a", "b"}} {
		errw.Reset()
		if code := runIO(args, strings.NewReader(""), &out, &errw); code != 2 {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
}
