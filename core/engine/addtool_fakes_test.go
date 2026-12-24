//go:build fakes

package engine_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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
	"github.com/dlebee/credential-vault/core/fakes/testhome"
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

func TestAddToolKubelogin(t *testing.T) {
	requireWasip1Engine(t)
	root := repoRoot(t)
	plugin := filepath.Join(root, "plugins", "azure-cli")
	dist := t.TempDir()
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	make := exec.Command("make", "dist", "DIST="+dist)
	make.Dir = plugin
	if out, err := make.CombinedOutput(); err != nil {
		t.Fatalf("make dist: %v\n%s", err, out)
	}
	cliBin := filepath.Join(t.TempDir(), "cli")
	build := exec.Command("go", "build", "-trimpath", "-o", cliBin, "./cli")
	build.Dir = plugin
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build cli: %v\n%s", err, out)
	}
	standin := filepath.Join(t.TempDir(), "azstandin")
	build = exec.Command("go", "build", "-trimpath", "-o", standin, "./azstandin")
	build.Dir = plugin
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build standin: %v\n%s", err, out)
	}
	binDir := t.TempDir()
	if err := copyMode(standin, filepath.Join(binDir, "az")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	gh := startAzureTools(t)
	engRoot, err := os.MkdirTemp(testhome.TempRoot(), "cvea")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(engRoot) })

	bio := biofake.New()
	pr := promptfake.New()
	enc := sealfake.New(bridge{a: bio})
	hyper := vmfake.New()
	inet, err := inetfake.Start(inetfake.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })
	caFile := filepath.Join(engRoot, "fake-ca.pem")
	if err := os.WriteFile(caFile, inet.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)

	guest := func(g vmfake.GuestEnv) {
		dir, err := os.MkdirTemp("", "cvag")
		if err != nil {
			return
		}
		defer os.RemoveAll(dir)
		sup, err := supervisor.New(supervisor.Config{
			Vault:      g.Vault(),
			Dir:        filepath.Join(dir, "run"),
			DataDir:    filepath.Join(dir, "data"),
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
	}
	if err := hyper.SetGuest(guest); err != nil {
		t.Fatal(err)
	}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, ok := egress.DialHost(ctx)
		if !ok {
			return nil, fmt.Errorf("missing dial host for %s", address)
		}
		return inet.DialContext(ctx, network, net.JoinHostPort(host, "443"))
	}
	eng, err := engine.New(engine.Config{
		Root:        engRoot,
		Approver:    bio,
		Sealer:      enc,
		Hypervisor:  hyper,
		Prompt:      pr,
		DialContext: dial,
		Resolver:    pubDNS{},
		Arch:        runtime.GOARCH,
		Sources:     &toolsrc.Resolver{GitHubAPI: gh.URL},
		DaemonFile: func(pluginID, daemonName, installed string) (string, error) {
			if pluginID == "azure-cli" && daemonName == "cli" {
				return cliBin, nil
			}
			return installed, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	approveEngine(t, bio, 1)
	if err := eng.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	approveEngine(t, bio, 1)
	if _, err := eng.CreateVault(context.Background(), "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	approveEngine(t, bio, 1)
	if err := eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/azure-cli"},
		Folder: &releases.LocalFolder{Dir: dist},
	}
	plan, err := eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	approveEngine(t, bio, 1)
	if err := eng.Install(context.Background(), plan, installer.Choices{}, "Add Azure CLI to vault prod."); err != nil {
		t.Fatal(err)
	}

	approveEngine(t, bio, 1)
	view, err := eng.PluginEvent(context.Background(), "prod", "azure-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "add-kubelogin"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(view), "method not found") || strings.Contains(string(view), "addTool") && strings.Contains(string(view), "error") {
		t.Fatalf("add view %s", view)
	}
	recs, err := eng.Installed("prod")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rec := range recs {
		if rec.ID == "azure-cli" {
			for _, name := range rec.Optional {
				if name == "kubelogin" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("kubelogin not recorded: %+v view %s", recs, view)
	}
	reqs := bio.Requests()
	if len(reqs) == 0 || !strings.Contains(reqs[len(reqs)-1].Reason, "kubelogin") {
		t.Fatalf("approval %+v", reqs)
	}
}

func TestAddToolNotRecordedWhenPushFails(t *testing.T) {
	requireWasip1Engine(t)
	root := repoRoot(t)
	plugin := filepath.Join(root, "plugins", "azure-cli")
	dist := t.TempDir()
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	make := exec.Command("make", "dist", "DIST="+dist)
	make.Dir = plugin
	if out, err := make.CombinedOutput(); err != nil {
		t.Fatalf("make dist: %v\n%s", err, out)
	}
	cliBin := filepath.Join(t.TempDir(), "cli")
	build := exec.Command("go", "build", "-trimpath", "-o", cliBin, "./cli")
	build.Dir = plugin
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build cli: %v\n%s", err, out)
	}
	standin := filepath.Join(t.TempDir(), "azstandin")
	build = exec.Command("go", "build", "-trimpath", "-o", standin, "./azstandin")
	build.Dir = plugin
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build standin: %v\n%s", err, out)
	}
	binDir := t.TempDir()
	if err := copyMode(standin, filepath.Join(binDir, "az")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	gh := startAzureTools(t)
	engRoot, err := os.MkdirTemp(testhome.TempRoot(), "cvef")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(engRoot) })
	guestTools := filepath.Join(engRoot, "guest-tools")

	bio := biofake.New()
	pr := promptfake.New()
	enc := sealfake.New(bridge{a: bio})
	hyper := vmfake.New()
	inet, err := inetfake.Start(inetfake.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })
	caFile := filepath.Join(engRoot, "fake-ca.pem")
	if err := os.WriteFile(caFile, inet.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)

	guest := func(g vmfake.GuestEnv) {
		dir, err := os.MkdirTemp("", "cvag")
		if err != nil {
			return
		}
		defer os.RemoveAll(dir)
		sup, err := supervisor.New(supervisor.Config{
			Vault:      g.Vault(),
			Dir:        filepath.Join(dir, "run"),
			DataDir:    filepath.Join(dir, "data"),
			KillWait:   200 * time.Millisecond,
			ListenWait: 3 * time.Second,
		})
		if err != nil {
			return
		}
		ag, err := agent.New(agent.Config{
			Vault:      g.Vault(),
			ToolsDir:   guestTools,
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
	}
	if err := hyper.SetGuest(guest); err != nil {
		t.Fatal(err)
	}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, ok := egress.DialHost(ctx)
		if !ok {
			return nil, fmt.Errorf("missing dial host for %s", address)
		}
		return inet.DialContext(ctx, network, net.JoinHostPort(host, "443"))
	}
	eng, err := engine.New(engine.Config{
		Root:        engRoot,
		Approver:    bio,
		Sealer:      enc,
		Hypervisor:  hyper,
		Prompt:      pr,
		DialContext: dial,
		Resolver:    pubDNS{},
		Arch:        runtime.GOARCH,
		Sources:     &toolsrc.Resolver{GitHubAPI: gh.URL},
		DaemonFile: func(pluginID, daemonName, installed string) (string, error) {
			if pluginID == "azure-cli" && daemonName == "cli" {
				return cliBin, nil
			}
			return installed, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	approveEngine(t, bio, 1)
	if err := eng.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	approveEngine(t, bio, 1)
	if _, err := eng.CreateVault(context.Background(), "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	approveEngine(t, bio, 1)
	if err := eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/azure-cli"},
		Folder: &releases.LocalFolder{Dir: dist},
	}
	plan, err := eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	approveEngine(t, bio, 1)
	if err := eng.Install(context.Background(), plan, installer.Choices{}, "Add Azure CLI to vault prod."); err != nil {
		t.Fatal(err)
	}

	if err := os.RemoveAll(guestTools); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(guestTools, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}

	approveEngine(t, bio, 1)
	view, err := eng.PluginEvent(context.Background(), "prod", "azure-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "add-kubelogin"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "error") && !strings.Contains(string(view), "tools") {
		t.Fatalf("failed push view %s", view)
	}
	recs, err := eng.Installed("prod")
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range recs {
		if rec.ID != "azure-cli" {
			continue
		}
		for _, name := range rec.Optional {
			if name == "kubelogin" {
				t.Fatalf("kubelogin recorded after a failed push: %+v", rec)
			}
		}
	}
}

func requireWasip1Engine(t *testing.T) {
	t.Helper()
	out, err := exec.Command("go", "tool", "dist", "list").Output()
	if err != nil {
		t.Skipf("GOOS=wasip1 GOARCH=wasm builds are unavailable: %v", err)
	}
	if !strings.Contains(string(out), "wasip1/wasm") {
		t.Skip("GOOS=wasip1 GOARCH=wasm builds are unavailable")
	}
}

func approveEngine(t *testing.T, bio *biofake.Approver, n int) {
	t.Helper()
	seq := make([]biometric.Result, n)
	for i := range seq {
		seq[i] = biometric.Approved
	}
	if err := bio.Script(seq...); err != nil {
		t.Fatal(err)
	}
}

func copyMode(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o755)
}

type azureTool struct {
	owner, repo, tag, tool, version string
	body                            []byte
}

func startAzureTools(t *testing.T) *httptest.Server {
	t.Helper()
	repos := []azureTool{
		{owner: "Azure", repo: "azure-cli", tag: "v2.94.1", tool: "az", version: "2.94.1", body: []byte("az-standin-bytes")},
		{owner: "Azure", repo: "kubelogin", tag: "v0.2.22", tool: "kubelogin", version: "0.2.22", body: []byte("kubelogin-bytes")},
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		for _, repo := range repos {
			list := "/repos/" + repo.owner + "/" + repo.repo + "/releases"
			if r.URL.Path == list {
				writeAzureRelease(w, srv.URL, repo)
				return
			}
			prefix := list + "/download/" + repo.tag + "/"
			if strings.HasPrefix(r.URL.Path, prefix) {
				serveAzureAsset(w, repo, strings.TrimPrefix(r.URL.Path, prefix))
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeAzureRelease(w http.ResponseWriter, base string, repo azureTool) {
	assets := []map[string]any{}
	for _, arch := range []string{"arm64", "amd64"} {
		name := fmt.Sprintf("%s_%s_linux_%s.tar.gz", repo.tool, repo.version, arch)
		assets = append(assets, map[string]any{
			"name":                 name,
			"browser_download_url": base + "/repos/" + repo.owner + "/" + repo.repo + "/releases/download/" + repo.tag + "/" + name,
			"size":                 len(repo.body),
		})
	}
	sums := azureSums(repo)
	assets = append(assets, map[string]any{
		"name":                 "SHA256SUMS",
		"browser_download_url": base + "/repos/" + repo.owner + "/" + repo.repo + "/releases/download/" + repo.tag + "/SHA256SUMS",
		"size":                 len(sums),
	})
	_ = json.NewEncoder(w).Encode([]map[string]any{{
		"tag_name": repo.tag,
		"draft":    false,
		"assets":   assets,
	}})
}

func serveAzureAsset(w http.ResponseWriter, repo azureTool, name string) {
	if name == "SHA256SUMS" {
		_, _ = w.Write([]byte(azureSums(repo)))
		return
	}
	for _, arch := range []string{"arm64", "amd64"} {
		want := fmt.Sprintf("%s_%s_linux_%s.tar.gz", repo.tool, repo.version, arch)
		if name == want {
			_, _ = w.Write(repo.body)
			return
		}
	}
	http.Error(w, "missing", http.StatusNotFound)
}

func azureSums(repo azureTool) string {
	sum := sha256.Sum256(repo.body)
	hexSum := hex.EncodeToString(sum[:])
	var b strings.Builder
	for _, arch := range []string{"arm64", "amd64"} {
		fmt.Fprintf(&b, "%s  %s_%s_linux_%s.tar.gz\n", hexSum, repo.tool, repo.version, arch)
	}
	return b.String()
}
