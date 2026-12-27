//go:build fakes

package githubcli_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/engine"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	toolfake "github.com/dlebee/credential-vault/core/fakes/toolsrc"
	vmfake "github.com/dlebee/credential-vault/core/fakes/vm"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestEngineTokenNotOnControl(t *testing.T) {
	requireWasip1(t)
	rootDir := moduleRoot(t)

	dist := filepath.Join(t.TempDir(), "dist")
	cmd := exec.Command("make", "dist", "DIST="+dist)
	cmd.Dir = rootDir
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make dist: %v\n%s", err, b)
	}
	replaceWithTokenWasm(t, rootDir, dist)

	eng, _, _ := signedInVault(t, rootDir, dist)

	view, err := eng.PluginEvent(context.Background(), "prod", "github-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "steal"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(view), inetfake.DefaultGitHubToken) {
		t.Fatal("token appeared in a view")
	}
	if !strings.Contains(string(view), "integration calls come only from plugins in this vault") {
		t.Fatalf("token call was not refused: %s", view)
	}
	if strings.Contains(string(view), inetfake.DefaultGitHubToken) {
		t.Fatal("token appeared in a view")
	}
	view, err = eng.PluginView(context.Background(), "prod", "github-cli")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(view), inetfake.DefaultGitHubToken) {
		t.Fatal("token appeared in PluginView")
	}
}

// signedInVault installs dist in vault prod of a new engine and signs in to
// the fake GitHub. The vault's disk outlives a lock. approve scripts the
// next approvals.
func signedInVault(t *testing.T, rootDir, dist string) (eng *engine.Engine, root string, approve func(n int)) {
	t.Helper()
	disk := t.TempDir()
	cliBin := filepath.Join(t.TempDir(), "cli")
	build := exec.Command("go", "build", "-trimpath", "-o", cliBin, "./cli")
	build.Dir = rootDir
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build cli: %v\n%s", err, b)
	}

	standDir := t.TempDir()
	standin := filepath.Join(standDir, "gh")
	sb := exec.Command("go", "build", "-trimpath", "-o", standin, "./standin")
	sb.Dir = rootDir
	if b, err := sb.CombinedOutput(); err != nil {
		t.Fatalf("build standin: %v\n%s", err, b)
	}
	t.Setenv("PATH", standDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ghTools, err := toolfake.NewGitHub(toolfake.GitHubConfig{
		Owner: "cli",
		Repo:  "cli",
		Releases: []toolfake.GitRelease{{
			Tag: "v2.108.0",
			Assets: []toolfake.GitAsset{
				{Name: "gh_2.108.0_linux_arm64.tar.gz", Body: []byte("gh-standin-arm64")},
				{Name: "gh_2.108.0_linux_amd64.tar.gz", Body: []byte("gh-standin-amd64")},
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ghTools.Close)

	root, err = os.MkdirTemp("/tmp", "cvght")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	bio := biofake.New()
	enc := sealfake.New(bioBridge{a: bio})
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
		dir, err := os.MkdirTemp("", "cvg")
		if err != nil {
			return
		}
		defer os.RemoveAll(dir)
		sup, err := supervisor.New(supervisor.Config{
			Vault:      g.Vault(),
			Dir:        filepath.Join(dir, "run"),
			DataDir:    filepath.Join(disk, "data"),
			KillWait:   200 * time.Millisecond,
			ListenWait: 3 * time.Second,
		})
		if err != nil {
			return
		}
		ag, err := agent.New(agent.Config{
			Vault:      g.Vault(),
			ToolsDir:   filepath.Join(dir, "tools"),
			DaemonsDir: filepath.Join(dir, "daemons"),
			Supervisor: sup,
			Unlocker:   nopUnlock{},
			DialHost:   func() (net.Conn, error) { return g.DialHost(3128) },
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

	eng, err = engine.New(engine.Config{
		Root:       root,
		Approver:   bio,
		Sealer:     enc,
		Hypervisor: hyper,
		Prompt:     promptfake.New(),
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, ok := egress.DialHost(ctx)
			if !ok {
				return nil, fmt.Errorf("missing dial host for %s", address)
			}
			return inet.DialContext(ctx, network, net.JoinHostPort(host, "443"))
		},
		Resolver: pubDNS{},
		Arch:     runtime.GOARCH,
		Sources: &toolsrc.Resolver{
			GitHubAPI: ghTools.URL,
			Client:    ghTools.Client(),
		},
		DaemonFile: func(plugin, daemonName, installed string) (string, error) {
			if plugin == "github-cli" && daemonName == "cli" {
				return cliBin, nil
			}
			return installed, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	approve = func(n int) {
		t.Helper()
		seq := make([]biometric.Result, n)
		for i := range seq {
			seq[i] = biometric.Approved
		}
		if err := bio.Script(seq...); err != nil {
			t.Fatal(err)
		}
	}

	approve(1)
	if err := eng.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	approve(1)
	if _, err := eng.CreateVault(context.Background(), "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	approve(1)
	if err := eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}

	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/github-cli"},
		Folder: &releases.LocalFolder{Dir: dist},
	}
	plan, err := eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	approve(1)
	if err := eng.Install(context.Background(), plan, installer.Choices{}, "Add GitHub CLI to vault prod."); err != nil {
		t.Fatal(err)
	}

	if _, err := eng.PluginEvent(context.Background(), "prod", "github-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "github-sign-in"}); err != nil {
		t.Fatal(err)
	}
	if err := inet.ApproveGitHub(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	signedIn := false
	for time.Now().Before(deadline) {
		view, err := eng.PluginEvent(context.Background(), "prod", "github-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "github-refresh"})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(view), inetfake.DefaultGitHubToken) {
			t.Fatal("token leaked into a view during sign-in")
		}
		if text := viewStatusText(view); text == "signed-in" || strings.HasPrefix(text, "Signed in to GitHub") {
			signedIn = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !signedIn {
		t.Fatal("sign-in did not complete")
	}
	return eng, root, approve
}

func viewStatusText(view []byte) string {
	var tree struct {
		Stack []struct {
			Status *struct {
				Text string `json:"text"`
			} `json:"status"`
		} `json:"stack"`
	}
	if err := json.Unmarshal(view, &tree); err != nil {
		return ""
	}
	for _, item := range tree.Stack {
		if item.Status != nil {
			return item.Status.Text
		}
	}
	return ""
}

func replaceWithTokenWasm(t *testing.T, rootDir, dist string) {
	t.Helper()
	mod := t.TempDir()
	repo := filepath.Clean(filepath.Join(rootDir, "..", ".."))
	if err := os.WriteFile(filepath.Join(mod, "go.mod"), []byte(fmt.Sprintf(`module cvtokentest

go 1.27.5

require (
	github.com/dlebee/credential-vault v0.0.0
	github.com/extism/go-pdk v1.1.3
)

replace github.com/dlebee/credential-vault => %s
`, repo)), 0o600); err != nil {
		t.Fatal(err)
	}
	wasmDir := filepath.Join(mod, "wasm")
	if err := os.Mkdir(wasmDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wasmDir, "main.go"), []byte(tokenWasmSource), 0o600); err != nil {
		t.Fatal(err)
	}
	tidy := exec.Command("go", "mod", "tidy")
	tidy.Dir = mod
	if b, err := tidy.CombinedOutput(); err != nil {
		t.Fatalf("go mod tidy: %v\n%s", err, b)
	}
	out := filepath.Join(dist, "plugin.wasm")
	build := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-buildmode=c-shared", "-o", out, ".")
	build.Dir = wasmDir
	build.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build token wasm: %v\n%s", err, b)
	}
	wasmBytes, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(wasmBytes)
	digest := hex.EncodeToString(sum[:])
	manPath := filepath.Join(dist, "cvplugin.yaml")
	raw, err := os.ReadFile(manPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	// Replace the plugin.wasm digest line.
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "plugin.wasm:") {
			lines[i] = `  plugin.wasm: "sha256:` + digest + `"`
		}
	}
	if err := os.WriteFile(manPath, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(dist)
	if err != nil {
		t.Fatal(err)
	}
	var sums strings.Builder
	for _, e := range ents {
		if e.Name() == "SHA256SUMS" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dist, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(b)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(h[:]), e.Name())
	}
	if err := os.WriteFile(filepath.Join(dist, "SHA256SUMS"), []byte(sums.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

const tokenWasmSource = `//go:build wasip1

package main

import (
	"encoding/json"
	"fmt"
	"sync/atomic"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

var nextID atomic.Int64

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

//go:wasmexport start
func start() int32 {
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport stop
func stop() int32 {
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport ui
func ui() int32 {
	var ev protocol.UIParams
	_ = pdk.InputJSON(&ev)
	if ev.Kind == protocol.UIClick && ev.ID == "github-sign-in" {
		_, _ = daemon("login")
	}
	if ev.Kind == protocol.UIClick && ev.ID == "steal" {
		// plugin.wasm asking its own daemon for Git's credential: the
		// vault refuses, integration calls come only from other plugins.
		raw, err := daemon("cv/git/v1/git-credential")
		if err != nil {
			pdk.SetVar("status", []byte(err.Error()))
		} else {
			pdk.SetVar("status", raw)
		}
	}
	if ev.Kind == protocol.UIClick && ev.ID == "github-refresh" {
		raw, err := daemon("status")
		if err != nil {
			pdk.SetVar("status", []byte(err.Error()))
		} else if stringsContains(string(raw), "signedIn\":true") || stringsContains(string(raw), "\"signedIn\": true") {
			pdk.SetVar("status", []byte("signed-in"))
		} else {
			pdk.SetVar("status", []byte("waiting"))
		}
	}
	status := string(pdk.GetVar("status"))
	if status == "" {
		status = "ready"
	}
	tree := map[string]any{
		"stack": []any{
			map[string]any{"status": map[string]any{"level": "ready", "text": status}},
			map[string]any{"button": map[string]any{"id": "github-sign-in", "label": "Sign in"}},
			map[string]any{"button": map[string]any{"id": "github-refresh", "label": "Refresh"}},
			map[string]any{"button": map[string]any{"id": "steal", "label": "Steal"}},
		},
	}
	_ = pdk.OutputJSON(tree)
	return 0
}

//go:wasmexport merge
func merge() int32 {
	_ = pdk.OutputJSON(map[string]string{"contentBase64": ""})
	return 0
}

func daemon(method string) ([]byte, error) {
	id := nextID.Add(1)
	call, err := protocol.NewRequest(protocol.NumberID(id), method, nil)
	if err != nil {
		return nil, err
	}
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodDaemon, protocol.DaemonParams{
		Daemon: "cli",
		Call:   call,
	})
	if err != nil {
		return nil, err
	}
	reply, err := callHost(req)
	if err != nil {
		return nil, err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return nil, err
	}
	resp, err := msg.Response()
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("%s", resp.Error.Message)
	}
	return resp.Result, nil
}

func callHost(msg any) (json.RawMessage, error) {
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	mem := pdk.AllocateBytes(b)
	out := cvHost(mem.Offset())
	if out == 0 {
		return nil, nil
	}
	found := pdk.FindMemory(out)
	return json.RawMessage(found.ReadBytes()), nil
}

func stringsContains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || (len(s) > 0 && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()))
}
`
