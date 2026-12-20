//go:build fakes

package git_test

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/engine"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	toolsrcfake "github.com/dlebee/credential-vault/core/fakes/toolsrc"
	vmfake "github.com/dlebee/credential-vault/core/fakes/vm"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/protocol"
)

type bridge struct{ a biometric.Approver }

func (b bridge) Approve(ctx context.Context, req sealer.Request) (sealer.Result, error) {
	res, err := b.a.Approve(ctx, biometric.Request{Vault: req.Vault, Reason: req.Reason})
	if err != nil {
		return sealer.Result{}, err
	}
	switch res {
	case biometric.Approved:
		return sealer.Result{Decision: sealer.Approved}, nil
	case biometric.TimedOut:
		return sealer.Result{Decision: sealer.TimedOut}, nil
	default:
		return sealer.Result{Decision: sealer.Cancelled}, nil
	}
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, fn func()) vaults.Timer {
	return time.AfterFunc(d, fn)
}

type pubDNS struct{}

func (pubDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}}, nil
}

type nopUnlock struct{}

func (nopUnlock) Unlock(context.Context, []byte) error { return nil }

type gitEngine struct {
	eng        *engine.Engine
	bio        *biofake.Approver
	pr         *promptfake.Prompter
	inet       *inetfake.Internet
	root       string
	dist       string
	helper     string
	exportPath string
	sshPath    string
}

func TestEngineGitScenario(t *testing.T) {
	g := bootGitEngine(t, "")

	// Git installs with no hosts: none is served until a plugin brings one
	// or you add one, which asks Touch ID.
	view, err := g.eng.PluginView(context.Background(), "prod", "git")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "Hosts") || strings.Contains(string(view), `"id":"host:github"`) {
		t.Fatalf("view %s", view)
	}
	approve(t, g.bio, 1)
	host, _ := protocol.NewStringValue("github.com")
	denied, _ := protocol.NewStringValue("denied")
	view, err = g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{
		Kind: protocol.UISubmit, ID: "add-host",
		Values: map[string]protocol.UIValue{"custom-pattern": host, "add-push": denied},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), `"id":"host:github"`) {
		t.Fatalf("added host missing: %s", view)
	}

	view, err = g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "edit:github"})
	if err != nil {
		t.Fatal(err)
	}
	token, _ := protocol.NewStringValue("paste")
	push, _ := protocol.NewStringValue("denied")
	view, err = g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{
		Kind: protocol.UISubmit, ID: "edit-host",
		Values: map[string]protocol.UIValue{"host-token": token, "host-push": push},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Save closed the editor: open the row again to paste.
	if _, err := g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "edit:github"}); err != nil {
		t.Fatal(err)
	}
	if err := g.pr.Script(promptfake.Answer{Value: []byte(inetfake.DefaultGitHubToken)}); err != nil {
		t.Fatal(err)
	}
	view, err = g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "paste-token"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(view), inetfake.DefaultGitHubToken) {
		t.Fatal("token leaked into the view")
	}

	sharedPath := filepath.Join(g.root, "exports", "git", "config")
	waitFileExists(t, g.exportPath)
	waitFileExists(t, sharedPath)
	exportBody, err := os.ReadFile(g.exportPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(exportBody), "sshCommand") {
		t.Fatal("export set core.sshCommand")
	}
	if strings.Contains(string(exportBody), "gpgsign") {
		t.Fatal("exported gitconfig must not contain gpgsign before Use to sign commits")
	}
	local := extraHeaderToken(string(exportBody))
	if local == "" {
		t.Fatal("no local channel token in the export")
	}
	portBytes, err := os.ReadFile(filepath.Join(g.root, "channels", "prod", "git", "git", "port"))
	if err != nil {
		t.Fatal(err)
	}
	port := strings.TrimSpace(string(portBytes))
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/github.com/acme/widgets.git/info/refs?service=git-upload-pack", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-CV-Token", local)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("git proxy status %d %s", resp.StatusCode, got)
	}

	// The host's switch: off takes github.com out of git's config (git on
	// the Mac uses its own login there) and the vault refuses it; on puts
	// it back.
	toggle := func(on bool) {
		t.Helper()
		v, err := g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{Kind: protocol.UIToggle, ID: "host:github", On: &on})
		if err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf(`"id":"host:github","label":"GitHub · github.com","value":%v`, on)
		if !strings.Contains(string(v), want) {
			t.Fatalf("switch after toggle %v: %s", on, v)
		}
	}
	fetchRefs := func() (int, string) {
		t.Helper()
		r, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/github.com/acme/widgets.git/info/refs?service=git-upload-pack", nil)
		r.Header.Set("X-CV-Token", local)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	toggle(false)
	if body, _ := os.ReadFile(g.exportPath); strings.Contains(string(body), "github.com/") {
		t.Fatalf("github.com still in git's config with its switch off:\n%s", body)
	}
	if code, body := fetchRefs(); code != http.StatusForbidden || !strings.Contains(body, "turned off on Git's Hosts tab") {
		t.Fatalf("switched-off host: %d %s", code, body)
	}
	toggle(true)
	if body, _ := os.ReadFile(g.exportPath); !strings.Contains(string(body), "github.com/") {
		t.Fatalf("github.com missing after switching it back on:\n%s", body)
	}
	if code, body := fetchRefs(); code != http.StatusOK {
		t.Fatalf("switched back on: %d %s", code, body)
	}

	view, err = g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "make-key-btn"})
	if err != nil {
		t.Fatal(err)
	}
	name, _ := protocol.NewStringValue("work")
	view, err = g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{
		Kind: protocol.UISubmit, ID: "make-key", Values: map[string]protocol.UIValue{"key-name": name},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "progress") {
		t.Fatalf("make-key busy view %s", view)
	}
	waitUntil(t, func() bool {
		v, err := g.eng.PluginView(context.Background(), "prod", "git")
		return err == nil && strings.Contains(string(v), `"ed25519"`) && !strings.Contains(string(v), `"progress"`)
	})
	view, err = g.eng.PluginView(context.Background(), "prod", "git")
	if err != nil {
		t.Fatal(err)
	}
	keyID := firstKeyID(t, view)
	view, err = g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{Kind: protocol.UISelect, ID: "ssh-keys", Rows: []string{keyID}})
	if err != nil {
		t.Fatal(err)
	}
	view, err = g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "use-key"})
	if err != nil {
		t.Fatal(err)
	}
	waitFileExists(t, g.exportPath)
	exportBody, err = os.ReadFile(g.exportPath)
	if err != nil {
		t.Fatal(err)
	}
	cfgText := string(exportBody)
	if strings.Contains(cfgText, "gpgsign") {
		t.Fatalf("without a helper the export must not contain gpgsign:\n%s", cfgText)
	}
	if !strings.Contains(cfgText, "format = ssh") || !strings.Contains(cfgText, "signingkey = ") {
		t.Fatalf("signing settings missing:\n%s", cfgText)
	}
	listed := gitConfigList(t, g.exportPath)
	if listed["gpg.format"] != "ssh" {
		t.Fatalf("gpg.format = %q\n%s", listed["gpg.format"], cfgText)
	}
	if _, ok := listed["commit.gpgsign"]; ok {
		t.Fatalf("no-helper export set commit.gpgsign\n%s", cfgText)
	}
	if _, ok := listed["gpg.ssh.program"]; ok {
		t.Fatalf("no-helper export set gpg.ssh.program\n%s", cfgText)
	}
	if strings.Contains(cfgText, "sshCommand") {
		t.Fatal("signing export set core.sshCommand")
	}
	plainCommit(t, g.exportPath)
	signThroughAgent(t, g.sshPath)
	signCommit(t, g.sshPath, g.exportPath, cfgText)

	if err := g.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := http.Get("http://127.0.0.1:" + port + "/github.com/acme/widgets.git/info/refs?service=git-upload-pack"); err == nil {
		t.Fatal("git channel worked after lock")
	}
	_ = view
}

func TestEngineGitSigningHelper(t *testing.T) {
	helper := installStandinHelper(t)
	g := bootGitEngine(t, helper)

	view, err := g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "make-key-btn"})
	if err != nil {
		t.Fatal(err)
	}
	name, _ := protocol.NewStringValue("work")
	view, err = g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{
		Kind: protocol.UISubmit, ID: "make-key", Values: map[string]protocol.UIValue{"key-name": name},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "progress") {
		t.Fatalf("make-key busy view %s", view)
	}
	waitUntil(t, func() bool {
		v, err := g.eng.PluginView(context.Background(), "prod", "git")
		return err == nil && strings.Contains(string(v), `"ed25519"`) && !strings.Contains(string(v), `"progress"`)
	})
	view, err = g.eng.PluginView(context.Background(), "prod", "git")
	if err != nil {
		t.Fatal(err)
	}
	keyID := firstKeyID(t, view)
	if _, err = g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{Kind: protocol.UISelect, ID: "ssh-keys", Rows: []string{keyID}}); err != nil {
		t.Fatal(err)
	}
	if _, err = g.eng.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "use-key"}); err != nil {
		t.Fatal(err)
	}
	waitFileExists(t, g.exportPath)
	exportBody, err := os.ReadFile(g.exportPath)
	if err != nil {
		t.Fatal(err)
	}
	cfgText := string(exportBody)
	if !strings.Contains(cfgText, "format = ssh") || !strings.Contains(cfgText, "signingkey = ") || !strings.Contains(cfgText, "gpgsign = true") {
		t.Fatalf("helper signing settings missing:\n%s", cfgText)
	}
	if strings.Contains(cfgText, "[credential-vault]") {
		t.Fatal("export must not write a vault name for the helper")
	}
	listed := gitConfigList(t, g.exportPath)
	if listed["gpg.ssh.program"] != helper {
		t.Fatalf("gpg.ssh.program = %q, want %q\n%s", listed["gpg.ssh.program"], helper, cfgText)
	}
	if listed["commit.gpgsign"] != "true" {
		t.Fatalf("commit.gpgsign = %q\n%s", listed["commit.gpgsign"], cfgText)
	}
	signCommitWithHelper(t, helper, g.sshPath, g.exportPath, cfgText)

	if err := g.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
}

func bootGitEngine(t *testing.T, helper string) *gitEngine {
	t.Helper()
	requireWasip1(t)
	dist := filepath.Join(moduleRoot(t), "dist")
	cmd := exec.Command("make", "dist")
	cmd.Dir = moduleRoot(t)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make dist: %v\n%s", err, b)
	}

	proxyBin := filepath.Join(t.TempDir(), "proxy")
	agentBin := filepath.Join(t.TempDir(), "agent")
	build := exec.Command("go", "build", "-tags", "fakes", "-o", proxyBin, "./proxy")
	build.Dir = moduleRoot(t)
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build proxy: %v\n%s", err, b)
	}
	build = exec.Command("go", "build", "-tags", "fakes", "-o", agentBin, "./agent")
	build.Dir = moduleRoot(t)
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build agent: %v\n%s", err, b)
	}

	gitBody := []byte("#!/bin/sh\necho git version 2.47.1\n")
	gh, err := toolsrcfake.NewGitHub(toolsrcfake.GitHubConfig{
		Owner: "git", Repo: "git",
		Releases: []toolsrcfake.GitRelease{{
			Tag:    "v2.47.1",
			Assets: []toolsrcfake.GitAsset{{Name: "git", Body: gitBody}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gh.Close)

	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "git"), gitBody, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	root, err := os.MkdirTemp("/tmp", "cvg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	bio := biofake.New()
	pr := promptfake.New()
	enc := sealfake.New(bridge{a: bio})
	hyper := vmfake.New()
	inet, err := inetfake.Start(inetfake.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })
	caFile := filepath.Join(root, "fake-ca.pem")
	if err := os.WriteFile(caFile, inet.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)

	if err := hyper.SetGuest(func(g vmfake.GuestEnv) {
		dir, err := os.MkdirTemp("", "cvgg")
		if err != nil {
			return
		}
		defer os.RemoveAll(dir)
		sup, err := supervisor.New(supervisor.Config{
			Vault: g.Vault(), Dir: filepath.Join(dir, "run"),
			DataDir:  filepath.Join(dir, "data"),
			KillWait: 200 * time.Millisecond, ListenWait: 3 * time.Second,
		})
		if err != nil {
			return
		}
		ag, err := agent.New(agent.Config{
			Vault: g.Vault(), ToolsDir: filepath.Join(dir, "tools"),
			DaemonsDir: filepath.Join(dir, "daemons"), Supervisor: sup,
			Unlocker: nopUnlock{},
			DialHost: func() (net.Conn, error) { return g.DialHost(3128) },
		})
		if err != nil {
			return
		}
		ln, err := g.ListenVsock(agent.DefaultVsockPort)
		if err != nil {
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() { _ = ag.Serve(ctx, ln) }()
		<-g.Stopping()
		cancel()
		_ = ln.Close()
		shut, done := context.WithTimeout(context.Background(), 2*time.Second)
		_ = sup.Shutdown(shut)
		done()
	}); err != nil {
		t.Fatal(err)
	}

	eng, err := engine.New(engine.Config{
		Root: root, Approver: bio, Sealer: enc, Hypervisor: hyper, Prompt: pr,
		Helper: helper,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, ok := egress.DialHost(ctx)
			if !ok {
				return nil, fmt.Errorf("missing dial host for %s", address)
			}
			return inet.DialContext(ctx, network, net.JoinHostPort(host, "443"))
		},
		Resolver: pubDNS{},
		Clock:    &fakeClock{now: time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)},
		Arch:     runtime.GOARCH,
		Sources: &toolsrc.Resolver{
			GitHubAPI:    gh.URL,
			AssetPattern: "git",
		},
		DaemonFile: func(plugin, daemonName, installed string) (string, error) {
			if plugin != "git" {
				return installed, nil
			}
			switch daemonName {
			case "proxy":
				return proxyBin, nil
			case "agent":
				return agentBin, nil
			default:
				return installed, nil
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	approve(t, bio, 1)
	if err := eng.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	approve(t, bio, 1)
	if _, err := eng.CreateVault(context.Background(), "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	approve(t, bio, 1)
	if err := eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}

	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/git"},
		Folder: &releases.LocalFolder{Dir: dist},
	}
	plan, err := eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	approve(t, bio, 1)
	if err := eng.Install(context.Background(), plan, installer.Choices{}, "Add Git to vault prod."); err != nil {
		t.Fatal(err)
	}

	return &gitEngine{
		eng: eng, bio: bio, pr: pr, inet: inet, root: root, dist: dist, helper: helper,
		exportPath: filepath.Join(root, "exports", "git", "prod.gitconfig"),
		sshPath:    filepath.Join(root, "sockets", "prod", "git", "ssh.sock"),
	}
}

func installStandinHelper(t *testing.T) string {
	t.Helper()
	src := filepath.Join(moduleRoot(t), "testdata", "helper")
	body, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "Credential Vault.app", "Contents", "MacOS")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "cv-helper")
	if err := os.WriteFile(dst, body, 0o700); err != nil {
		t.Fatal(err)
	}
	return dst
}

func gitConfigList(t *testing.T, path string) map[string]string {
	t.Helper()
	gitBin := realGit(t)
	cmd := exec.Command(gitBin, "config", "--file", path, "--list")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git config --file %s --list: %v\n%s", path, err, out)
	}
	got := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("git config line %q", line)
		}
		got[strings.ToLower(key)] = val
	}
	return got
}

func waitFileExists(t *testing.T, path string) {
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

func waitUntil(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out")
}

func firstKeyID(t *testing.T, view json.RawMessage) string {
	t.Helper()
	var tree any
	if err := json.Unmarshal(view, &tree); err != nil {
		t.Fatal(err)
	}
	id := findKeyID(tree)
	if id == "" {
		t.Fatalf("no signing key in view %s", view)
	}
	return id
}

func findKeyID(v any) string {
	switch n := v.(type) {
	case map[string]any:
		if table, ok := n["table"].(map[string]any); ok {
			if table["id"] == "ssh-keys" {
				rows, _ := table["rows"].([]any)
				if len(rows) > 0 {
					if row, ok := rows[0].(map[string]any); ok {
						id, _ := row["id"].(string)
						return id
					}
				}
			}
		}
		for _, child := range n {
			if id := findKeyID(child); id != "" {
				return id
			}
		}
	case []any:
		for _, child := range n {
			if id := findKeyID(child); id != "" {
				return id
			}
		}
	}
	return ""
}

func signCommit(t *testing.T, sshPath, exportPath, cfgText string) {
	t.Helper()
	requireSSHKeygen(t)
	gitBin := realGit(t)
	pub := signingKeyFromConfig(cfgText)
	if pub == "" {
		t.Fatal("export has no signing key")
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
		"SSH_AUTH_SOCK="+sshPath,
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

func plainCommit(t *testing.T, exportPath string) {
	t.Helper()
	gitBin := realGit(t)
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

func signCommitWithHelper(t *testing.T, helper, sshPath, exportPath, cfgText string) {
	t.Helper()
	requireSSHKeygen(t)
	gitBin := realGit(t)
	pub := signingKeyFromConfig(cfgText)
	if pub == "" {
		t.Fatal("export has no signing key")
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
		"CV_GIT_TEST_SSH_SOCK="+sshPath,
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
	_ = helper
}

func requireSSHKeygen(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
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

func signingKeyFromConfig(cfg string) string {
	for _, line := range strings.Split(cfg, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "signingkey = ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "signingkey = "))
		}
	}
	return ""
}

func approve(t *testing.T, bio *biofake.Approver, n int) {
	t.Helper()
	seq := make([]biometric.Result, n)
	for i := range seq {
		seq[i] = biometric.Approved
	}
	if err := bio.Script(seq...); err != nil {
		t.Fatal(err)
	}
}

func extraHeaderToken(cfg string) string {
	for _, line := range strings.Split(cfg, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "extraHeader = X-CV-Token:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "extraHeader = X-CV-Token:"))
		}
	}
	return ""
}

func signThroughAgent(t *testing.T, socket string) {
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
		t.Fatalf("dial ssh: %v", err)
	}
	defer conn.Close()
	if err := writeAgent(conn, []byte{11}); err != nil {
		t.Fatal(err)
	}
	reply, err := readAgent(conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(reply) < 5 || reply[0] != 12 {
		t.Fatalf("identities %v", reply)
	}
	blob, rest, ok := sshBytes(reply[5:])
	if !ok {
		t.Fatal("blob")
	}
	_, _, ok = sshString(rest)
	if !ok {
		t.Fatal("comment")
	}
	payload := []byte("engine commit")
	req := []byte{13}
	req = appendSSHBytes(req, blob)
	req = appendSSHBytes(req, payload)
	req = append(req, 0, 0, 0, 0)
	if err := writeAgent(conn, req); err != nil {
		t.Fatal(err)
	}
	sigReply, err := readAgent(conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(sigReply) < 1 || sigReply[0] != 14 {
		t.Fatalf("sign %v", sigReply)
	}
	sigBlob, _, ok := sshBytes(sigReply[1:])
	if !ok {
		t.Fatal("sig blob")
	}
	_, rest2, ok := sshString(sigBlob)
	if !ok {
		t.Fatal("algo")
	}
	rawSig, _, ok := sshBytes(rest2)
	if !ok {
		t.Fatal("raw sig")
	}
	_, pubRest, ok := sshString(blob)
	if !ok {
		t.Fatal("pub type")
	}
	rawPub, _, ok := sshBytes(pubRest)
	if !ok || len(rawPub) != ed25519.PublicKeySize {
		t.Fatal("raw pub")
	}
	if !ed25519.Verify(ed25519.PublicKey(rawPub), payload, rawSig) {
		t.Fatal("engine signature did not verify")
	}
}

func writeAgent(w io.Writer, body []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

func readAgent(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	body := make([]byte, n)
	_, err := io.ReadFull(r, body)
	return body, err
}

func sshString(b []byte) (string, []byte, bool) {
	if len(b) < 4 {
		return "", nil, false
	}
	n := binary.BigEndian.Uint32(b[:4])
	if int(n) > len(b)-4 {
		return "", nil, false
	}
	return string(b[4 : 4+n]), b[4+n:], true
}

func sshBytes(b []byte) ([]byte, []byte, bool) {
	s, rest, ok := sshString(b)
	return []byte(s), rest, ok
}

func appendSSHBytes(b, v []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(v)))
	b = append(b, n[:]...)
	return append(b, v...)
}
