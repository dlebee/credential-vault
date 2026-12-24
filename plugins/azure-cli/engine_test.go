//go:build fakes

package azurecli_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestEngineAzureCLIFlow(t *testing.T) {
	requireWasip1(t)
	rootPlugin := moduleRoot(t)
	dist := t.TempDir()
	runMakeDist(t, rootPlugin, dist)

	cliBin := filepath.Join(t.TempDir(), "cli")
	build := exec.Command("go", "build", "-trimpath", "-o", cliBin, "./cli")
	build.Dir = rootPlugin
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build cli: %v\n%s", err, out)
	}

	standin := filepath.Join(t.TempDir(), "azstandin")
	build = exec.Command("go", "build", "-trimpath", "-o", standin, "./azstandin")
	build.Dir = rootPlugin
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build standin: %v\n%s", err, out)
	}
	binDir := t.TempDir()
	azPath := filepath.Join(binDir, "az")
	if err := copyFileMode(standin, azPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	gh := startToolGitHub(t)
	root, err := os.MkdirTemp("/tmp", "cva")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	bio := biofake.New()
	pr := promptfake.New()
	enc := sealfake.New(engineBridge{a: bio})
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

	guest := func(g vmfake.GuestEnv) {
		dir, err := os.MkdirTemp("", "cvg")
		if err != nil {
			return
		}
		defer os.RemoveAll(dir)
		sup, err := supervisor.New(supervisor.Config{
			Vault:      g.Vault(),
			Dir:        filepath.Join(dir, "run"),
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

	t.Setenv("HOME", filepath.Join(root, "home")) // the switch edits ~/.zshrc
	if err := os.MkdirAll(filepath.Join(root, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(engine.Config{
		Root:        root,
		Helper:      cliBin,
		Approver:    bio,
		Sealer:      enc,
		Hypervisor:  hyper,
		Prompt:      pr,
		DialContext: dial,
		Resolver:    pubDNS{},
		Arch:        runtime.GOARCH,
		Sources: &toolsrc.Resolver{
			GitHubAPI: gh.URL,
		},
		DaemonFile: func(plugin, daemonName, installed string) (string, error) {
			if plugin == "azure-cli" && daemonName == "cli" {
				return cliBin, nil
			}
			return installed, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	approveN(t, bio, 1)
	if err := eng.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	approveN(t, bio, 1)
	if _, err := eng.CreateVault(context.Background(), "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	approveN(t, bio, 1)
	if err := eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}

	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/azure-cli"},
		Folder: &releases.LocalFolder{Dir: dist},
	}
	plan, err := eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	approveN(t, bio, 1)
	if err := eng.Install(context.Background(), plan, installer.Choices{}, "Add Azure CLI to vault prod."); err != nil {
		t.Fatalf("install: %v", err)
	}

	view, err := eng.PluginView(context.Background(), "prod", "azure-cli")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "Not signed in to Azure") {
		t.Fatalf("signed-out view %s", view)
	}

	view, err = eng.PluginEvent(context.Background(), "prod", "azure-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "azure-sign-in"})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(string(view), "Signed in to Azure") {
			break
		}
		time.Sleep(20 * time.Millisecond)
		view, err = eng.PluginView(context.Background(), "prod", "azure-cli")
		if err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(string(view), "Signed in to Azure") {
		t.Fatalf("signed-in view %s", view)
	}
	if !strings.Contains(string(view), "lab@example.com") {
		t.Fatalf("account missing %s", view)
	}

	// Nothing to pick or save: no subscription form in the view.
	if strings.Contains(string(view), "subscriptions-form") {
		t.Fatalf("subscription form still in the view %s", view)
	}

	// az on the Mac: off until the person switches it on, which takes their
	// approval.
	if raw, err := os.ReadFile(filepath.Join(root, "exports", "azure-cli", "az", "prod", "proxy")); err != nil || len(raw) != 0 {
		t.Fatalf("before the switch: %q %v", raw, err)
	}
	on := true
	approveN(t, bio, 1)
	view, err = eng.PluginEvent(context.Background(), "prod", "azure-cli", protocol.UIParams{Kind: protocol.UIToggle, ID: "az-on-mac", On: &on})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "CV_VAULT=prod") {
		t.Fatalf("after the switch %s", view)
	}

	// The files for az on the Mac are there, and the channel they name
	// reaches the proxy in the vault, which answers sign-in itself.
	exported := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, "exports", "azure-cli", "az", "prod", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if !strings.Contains(exported("azureProfile.json"), "lab@example.com") || !strings.Contains(exported("msal_token_cache.json"), "cv-placeholder-") {
		t.Fatal("the files for az on the Mac are not the signed-in account's")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(exported("ca.pem"))) {
		t.Fatal("no certificate for az on the Mac")
	}
	proxy, err := url.Parse(strings.TrimSpace(exported("proxy")))
	if err != nil {
		t.Fatal(err)
	}
	mac := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}}
	resp, err := mac.Get("https://login.microsoftonline.com/common/discovery/instance?api-version=1.1")
	if err != nil {
		t.Fatalf("through the channel: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("through the channel: %s", resp.Status)
	}
	// The vault's own network rules decide the rest.
	resp, err = mac.Get("https://no-rule.vault.azure.net/secrets")
	if err != nil {
		t.Fatalf("a host without a rule: %v", err)
	}
	said, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(said), "vault prod has no network rule for no-rule.vault.azure.net:443") {
		t.Fatalf("a host without a rule: %s %s", resp.Status, said)
	}

	if err := eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := mac.Get("https://login.microsoftonline.com/common/discovery/instance"); err == nil {
		t.Fatal("a locked vault still answers az")
	}
	view, err = eng.PluginView(context.Background(), "prod", "azure-cli")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "not running") {
		t.Fatalf("locked view %s", view)
	}
}

type engineBridge struct{ a biometric.Approver }

func (b engineBridge) Approve(ctx context.Context, req sealer.Request) (sealer.Result, error) {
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

type nopUnlock struct{}

func (nopUnlock) Unlock(context.Context, []byte) error { return nil }

type pubDNS struct{}

func (pubDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}}, nil
}

func approveN(t *testing.T, bio *biofake.Approver, n int) {
	t.Helper()
	seq := make([]biometric.Result, n)
	for i := range seq {
		seq[i] = biometric.Approved
	}
	if err := bio.Script(seq...); err != nil {
		t.Fatal(err)
	}
}

func copyFileMode(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o755)
}

type toolRepo struct {
	owner, repo, tag, tool, version string
	body                            []byte
}

func startToolGitHub(t *testing.T) *httptest.Server {
	t.Helper()
	repos := []toolRepo{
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
				writeReleaseList(w, srv.URL, repo)
				return
			}
			prefix := list + "/download/" + repo.tag + "/"
			if strings.HasPrefix(r.URL.Path, prefix) {
				name := strings.TrimPrefix(r.URL.Path, prefix)
				serveToolAsset(w, r, repo, name)
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeReleaseList(w http.ResponseWriter, base string, repo toolRepo) {
	assets := []map[string]any{}
	for _, arch := range []string{"arm64", "amd64"} {
		name := fmt.Sprintf("%s_%s_linux_%s.tar.gz", repo.tool, repo.version, arch)
		assets = append(assets, map[string]any{
			"name":                 name,
			"browser_download_url": base + "/repos/" + repo.owner + "/" + repo.repo + "/releases/download/" + repo.tag + "/" + name,
			"size":                 len(repo.body),
		})
	}
	sums := toolSums(repo)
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

func serveToolAsset(w http.ResponseWriter, r *http.Request, repo toolRepo, name string) {
	if name == "SHA256SUMS" {
		_, _ = w.Write([]byte(toolSums(repo)))
		return
	}
	for _, arch := range []string{"arm64", "amd64"} {
		want := fmt.Sprintf("%s_%s_linux_%s.tar.gz", repo.tool, repo.version, arch)
		if name == want {
			_, _ = w.Write(repo.body)
			return
		}
	}
	http.NotFound(w, r)
}

func toolSums(repo toolRepo) string {
	sum := sha256.Sum256(repo.body)
	hexSum := hex.EncodeToString(sum[:])
	var b strings.Builder
	for _, arch := range []string{"arm64", "amd64"} {
		fmt.Fprintf(&b, "%s  %s_%s_linux_%s.tar.gz\n", hexSum, repo.tool, repo.version, arch)
	}
	return b.String()
}
