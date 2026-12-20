package gitconfig_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/plugins/git/gitconfig"
)

func TestRenderGitConfig(t *testing.T) {
	helper := "/Applications/Credential Vault.app/Contents/MacOS/cv-helper"
	pub := "ssh-ed25519 AAAATEST work@prod"
	cases := []struct {
		name       string
		file       gitconfig.File
		wantKeys   map[string]string
		absentKeys []string
	}{
		{
			name: "no signing key",
			file: gitconfig.File{
				Vault: "prod", GitAddr: "127.0.0.1:9", Local: "local",
				Hosts: []gitconfig.Host{{Patterns: []string{"github.com", "*.visualstudio.com"}}},
			},
			wantKeys: map[string]string{
				"http.http://127.0.0.1:9/.extraheader":         "X-CV-Token: local",
				"url.http://127.0.0.1:9/github.com/.insteadof": "https://github.com/",
			},
			absentKeys: []string{"gpg.format", "gpg.ssh.program", "commit.gpgsign", "user.signingkey"},
		},
		{
			name: "signing without helper",
			file: gitconfig.File{
				Vault: "prod", GitAddr: "127.0.0.1:9", Local: "local",
				Hosts:   []gitconfig.Host{{Patterns: []string{"github.com"}}},
				Signing: gitconfig.Signing{Public: pub, Sign: true},
			},
			wantKeys: map[string]string{
				"gpg.format":      "ssh",
				"user.signingkey": pub,
			},
			absentKeys: []string{"gpg.ssh.program", "commit.gpgsign", "credential-vault.vault"},
		},
		{
			name: "signing with helper path containing a space",
			file: gitconfig.File{
				Vault: "prod", GitAddr: "127.0.0.1:9", Local: "local",
				Hosts:   []gitconfig.Host{{Patterns: []string{"github.com"}}},
				Signing: gitconfig.Signing{Public: pub, Sign: true},
				Helper:  helper,
			},
			wantKeys: map[string]string{
				"gpg.format":      "ssh",
				"gpg.ssh.program": helper,
				"user.signingkey": pub,
				"commit.gpgsign":  "true",
			},
			absentKeys: []string{"credential-vault.vault"},
		},
	}
	gitBin := realGit(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text := gitconfig.Render(tc.file)
			if strings.Contains(text, "sshCommand") {
				t.Fatal("export must not set core.sshCommand")
			}
			if strings.Contains(text, "[credential-vault]") {
				t.Fatal("export must not write a vault name for the helper")
			}
			if strings.Contains(text, "insteadOf = https://*.") {
				t.Fatal("wildcard insteadOf is not a git prefix")
			}
			path := filepath.Join(t.TempDir(), "prod.gitconfig")
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			listed := gitConfigList(t, gitBin, path)
			for key, want := range tc.wantKeys {
				got, ok := listed[strings.ToLower(key)]
				if !ok {
					t.Fatalf("missing %s in %v\n%s", key, listed, text)
				}
				if got != want {
					t.Fatalf("%s = %q, want %q\n%s", key, got, want, text)
				}
			}
			for _, key := range tc.absentKeys {
				if _, ok := listed[strings.ToLower(key)]; ok {
					t.Fatalf("%s should be absent\n%s", key, text)
				}
			}
		})
	}
}

func TestQuote(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{`/tmp/cv-helper`, `"/tmp/cv-helper"`},
		{`/Applications/Credential Vault.app/Contents/MacOS/cv-helper`, `"/Applications/Credential Vault.app/Contents/MacOS/cv-helper"`},
		{`a"b`, `"a\"b"`},
		{`a\b`, `"a\\b"`},
	}
	for _, tc := range cases {
		if got := gitconfig.Quote(tc.in); got != tc.want {
			t.Errorf("Quote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHelperExportSignsCommit(t *testing.T) {
	requireSSHKeygen(t)
	gitBin := realGit(t)

	helperDir := filepath.Join(t.TempDir(), "Credential Vault.app", "Contents", "MacOS")
	if err := os.MkdirAll(helperDir, 0o700); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(helperDir, "cv-helper")
	copyStandinHelper(t, helper)

	sshSock, pub := startSigningAgent(t)
	text := gitconfig.Render(gitconfig.File{
		Vault:   "prod",
		GitAddr: "127.0.0.1:9",
		Local:   "local",
		Hosts:   []gitconfig.Host{{Patterns: []string{"github.com"}}},
		Signing: gitconfig.Signing{Public: pub, Sign: true},
		Helper:  helper,
	})
	exportPath := filepath.Join(t.TempDir(), "prod.gitconfig")
	if err := os.WriteFile(exportPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	listed := gitConfigList(t, gitBin, exportPath)
	if listed["gpg.ssh.program"] != helper {
		t.Fatalf("gpg.ssh.program = %q, want %q\n%s", listed["gpg.ssh.program"], helper, text)
	}

	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	if err := os.Mkdir(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(dir, "allowed")
	if err := os.WriteFile(allowed, []byte("lab@example.com "+pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(),
		"GIT_CONFIG_GLOBAL="+exportPath,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Lab",
		"GIT_AUTHOR_EMAIL=lab@example.com",
		"GIT_COMMITTER_NAME=Lab",
		"GIT_COMMITTER_EMAIL=lab@example.com",
		"SSH_AUTH_SOCK="+filepath.Join(dir, "no-vault-agent.sock"),
		"CV_GIT_TEST_SSH_SOCK="+sshSock,
	)
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command(gitBin, args...)
		cmd.Dir = repo
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	run("init", "-q")
	run("-c", "user.name=Lab", "-c", "user.email=lab@example.com", "commit", "--allow-empty", "-S", "-m", "signed")
	cmd := exec.Command(gitBin, "-c", "gpg.ssh.allowedSignersFile="+allowed, "log", "-1", "--show-signature")
	cmd.Dir = repo
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("verify: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "Good") && !strings.Contains(string(out), "good") {
		t.Fatalf("signature not verified:\n%s", out)
	}
}

func TestNoHelperPlainCommit(t *testing.T) {
	gitBin := realGit(t)
	text := gitconfig.Render(gitconfig.File{
		Vault:   "prod",
		GitAddr: "127.0.0.1:9",
		Local:   "local",
		Signing: gitconfig.Signing{Public: "ssh-ed25519 AAAATEST work@prod", Sign: true},
	})
	exportPath := filepath.Join(t.TempDir(), "prod.gitconfig")
	if err := os.WriteFile(exportPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	listed := gitConfigList(t, gitBin, exportPath)
	if _, ok := listed["commit.gpgsign"]; ok {
		t.Fatalf("no-helper export set commit.gpgsign\n%s", text)
	}
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	if err := os.Mkdir(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(),
		"GIT_CONFIG_GLOBAL="+exportPath,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Lab",
		"GIT_AUTHOR_EMAIL=lab@example.com",
		"GIT_COMMITTER_NAME=Lab",
		"GIT_COMMITTER_EMAIL=lab@example.com",
		"SSH_AUTH_SOCK="+filepath.Join(dir, "no-vault-agent.sock"),
	)
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command(gitBin, args...)
		cmd.Dir = repo
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	run("init", "-q")
	run("-c", "user.name=Lab", "-c", "user.email=lab@example.com", "commit", "--allow-empty", "-m", "plain")
}

func gitConfigList(t *testing.T, gitBin, path string) map[string]string {
	t.Helper()
	cmd := exec.Command(gitBin, "config", "--file", path, "--list")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git config --file %s --list: %v\n%s", path, err, out)
	}
	got := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := sc.Text()
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("git config line %q", line)
		}
		got[strings.ToLower(key)] = val
	}
	return got
}

func realGit(t *testing.T) string {
	t.Helper()
	for _, p := range []string{"/opt/homebrew/bin/git", "/usr/bin/git", "/usr/local/bin/git"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	t.Skip("real git is not installed")
	return ""
}

func requireSSHKeygen(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
}

func copyStandinHelper(t *testing.T, dst string) {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	src := filepath.Join(filepath.Dir(file), "..", "testdata", "helper")
	body, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, body, 0o700); err != nil {
		t.Fatal(err)
	}
}

func startSigningAgent(t *testing.T) (sshSock, public string) {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "agent")
	build := exec.Command("go", "build", "-o", bin, ".")
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	build.Dir = filepath.Join(filepath.Dir(file), "..", "agent")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build agent: %v\n%s", err, out)
	}
	control := filepath.Join(root, "c.sock")
	sshSock = filepath.Join(root, "s.sock")
	data := filepath.Join(root, "data")
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"CV_VAULT=prod",
		"CV_CONTROL_SOCKET="+control,
		"CV_CHANNEL_SSH_SOCKET="+sshSock,
		"CV_DATA_DIR="+data,
	)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	waitPath(t, control)
	waitPath(t, sshSock)
	agentRPC(t, control, `{"jsonrpc":"2.0","id":1,"method":"makeKey","params":{"name":"work"}}`)
	deadline := time.Now().Add(2 * time.Second)
	var id string
	for time.Now().Before(deadline) {
		listed := agentRPC(t, control, `{"jsonrpc":"2.0","id":2,"method":"listKeys"}`)
		var body struct {
			Result struct {
				Keys []struct {
					ID     string `json:"id"`
					Public string `json:"public"`
				} `json:"keys"`
			} `json:"result"`
		}
		if err := json.Unmarshal(listed, &body); err != nil {
			t.Fatal(err)
		}
		if len(body.Result.Keys) > 0 {
			id = body.Result.Keys[0].ID
			public = body.Result.Keys[0].Public
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if id == "" || public == "" {
		t.Fatal("timed out waiting for signing key")
	}
	agentRPC(t, control, fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"useKey","params":{"id":%q}}`, id))
	return sshSock, public
}

func agentRPC(t *testing.T, socket, line string) []byte {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	var conn net.Conn
	var err error
	for time.Now().Before(deadline) {
		conn, err = net.Dial("unix", socket)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if conn == nil {
		t.Fatalf("dial %s: %v", socket, err)
	}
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
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(got, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Error != nil {
		t.Fatalf("rpc error %s", resp.Error.Message)
	}
	return got
}

func waitPath(t *testing.T, path string) {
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

// The URL forms Azure DevOps uses all reach the vault: git itself reads
// the rendered file and rewrites each. Prefixes for hosts the row does not
// cover, or that are not plain https://[user@]host/, are not written.
func TestOrganizationURLsRewrite(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git")
	}
	body := gitconfig.Render(gitconfig.File{
		Vault: "dev", GitAddr: "127.0.0.1:41000", Local: "lab-local",
		Hosts: []gitconfig.Host{{
			Patterns: []string{"dev.azure.com", "*.visualstudio.com"},
			URLs: []gitconfig.URL{
				{Prefix: "https://Contoso-Lab@dev.azure.com/", Host: "dev.azure.com"},
				{Prefix: "https://contoso-lab.visualstudio.com/", Host: "contoso-lab.visualstudio.com"},
				{Prefix: "https://evil.example.com/", Host: "evil.example.com"},
				{Prefix: "https://a.b.visualstudio.com/", Host: "a.b.visualstudio.com"},
				{Prefix: "https://x@dev.azure.com/", Host: "github.com"},
				{Prefix: "http://dev.azure.com/", Host: "dev.azure.com"},
				{Prefix: "https://dev.azure.com/org/", Host: "dev.azure.com"},
			},
		}},
	})
	file := filepath.Join(t.TempDir(), "dev.gitconfig")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"https://dev.azure.com/org/proj/_git/repo":            "http://127.0.0.1:41000/dev.azure.com/org/proj/_git/repo",
		"https://Contoso-Lab@dev.azure.com/org/proj/_git/repo": "http://127.0.0.1:41000/dev.azure.com/org/proj/_git/repo",
		"https://contoso-lab.visualstudio.com/proj/_git/repo":  "http://127.0.0.1:41000/contoso-lab.visualstudio.com/proj/_git/repo",
		"https://evil.example.com/x/y":                         "https://evil.example.com/x/y",
	} {
		cmd := exec.Command(gitBin, "-c", "include.path="+file, "ls-remote", "--get-url", in)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1"}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got := strings.TrimSpace(string(out)); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
	for _, bad := range []string{"evil.example.com", "a.b.visualstudio.com", "x@dev.azure.com", "http://dev.azure.com/", "dev.azure.com/org/"} {
		if strings.Contains(body, bad) {
			t.Errorf("wrote a rule for %s:\n%s", bad, body)
		}
	}
}
