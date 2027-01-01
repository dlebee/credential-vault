//go:build fakes

package azurecli_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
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

	"github.com/dlebee/credential-vault/core/audit"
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
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// azLab is an engine on fakes with the real plugin and daemon, and az played
// by the stand-in.
type azLab struct {
	eng  *engine.Engine
	bio  *biofake.Approver
	root string // the data folder; the home folder is home in it
	src  installer.Source
	// bin is the one folder on PATH: az, and what a test adds to it.
	bin     string
	standin string // the stand-in az, which is also the stand-in kubelogin
	inet    *inetfake.Internet
	disk    string // the vaults' own disks, one folder each
}

// labAKSToken is the one token the lab's AKS API takes and the stand-in az
// gives for AKS. It is nowhere else, so a test can look for it.
const labAKSToken = "lab-aks-token-4e8a1b7c9d2f"

// kubeParts is the Kubernetes plugin of this repository, built for a lab
// that holds both plugins.
type kubeParts struct {
	dist  string // its release folder
	kubed string // its daemon, for this machine
}

// buildKubernetes builds the Kubernetes plugin next to this one. Call it
// before newAZLab, which leaves only az on PATH.
func buildKubernetes(t *testing.T) kubeParts {
	t.Helper()
	requireWasip1(t)
	root := filepath.Join(moduleRoot(t), "..", "kubernetes")
	k := kubeParts{dist: t.TempDir(), kubed: filepath.Join(t.TempDir(), "kubed")}
	runMakeDist(t, root, k.dist)
	build := exec.Command("go", "build", "-trimpath", "-o", k.kubed, "./kubed")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build kubed: %v\n%s", err, out)
	}
	return k
}

// newAZLab makes the lab. With kube, the Kubernetes plugin can be
// installed in it too, and kubectl is a stand-in on PATH.
func newAZLab(t *testing.T, kube ...kubeParts) azLab {
	t.Helper()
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
	sources := &toolsrc.Resolver{}
	if len(kube) > 0 {
		kubectl := "#!/bin/sh\necho '{\"clientVersion\":{\"gitVersion\":\"v1.39.2\"}}'\n"
		if err := os.WriteFile(filepath.Join(binDir, "kubectl"), []byte(kubectl), 0o755); err != nil {
			t.Fatal(err)
		}
		kubeSrv, err := toolfake.NewKubernetes([]toolfake.KubeBinary{{Version: "1.39.2", Arch: runtime.GOARCH, Body: []byte("kubectl-standin")}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(kubeSrv.Close)
		sources.KubeBase = kubeSrv.URL
	}

	gh := startToolGitHub(t)
	sources.GitHubAPI = gh.URL
	root, err := os.MkdirTemp("/tmp", "cva")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	bio := biofake.New()
	pr := promptfake.New()
	enc := sealfake.New(engineBridge{a: bio})
	hyper := vmfake.New()
	inet, err := inetfake.Start(inetfake.Config{AKSToken: labAKSToken})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })
	if err := os.WriteFile(filepath.Join(binDir, "aks-token"), []byte(labAKSToken), 0o600); err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(root, "fake-ca.pem")
	if err := os.WriteFile(caFile, inet.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)

	disk := t.TempDir() // one folder for each vault; outlives a lock
	guest := func(g vmfake.GuestEnv) {
		dir, err := os.MkdirTemp("", "cvg")
		if err != nil {
			return
		}
		defer os.RemoveAll(dir)
		sup, err := supervisor.New(supervisor.Config{
			Vault:      g.Vault(),
			Dir:        filepath.Join(dir, "run"),
			DataDir:    filepath.Join(disk, g.Vault(), "data"),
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
		Sources:     sources,
		DaemonFile: func(plugin, daemonName, installed string) (string, error) {
			if plugin == "azure-cli" && daemonName == "cli" {
				return cliBin, nil
			}
			if plugin == "kubernetes" && daemonName == "kubed" && len(kube) > 0 {
				return kube[0].kubed, nil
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
	return azLab{eng: eng, bio: bio, root: root, bin: binDir, standin: standin, inet: inet, disk: disk, src: installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/azure-cli"},
		Folder: &releases.LocalFolder{Dir: dist},
	}}
}

// addVault makes an open vault with Azure CLI, signed in.
func (l azLab) addVault(t *testing.T, vault string) {
	t.Helper()
	ctx := context.Background()
	approveN(t, l.bio, 1)
	if _, err := l.eng.CreateVault(ctx, vault, vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	approveN(t, l.bio, 1)
	if err := l.eng.Unlock(ctx, vault, "unlock "+vault, 0); err != nil {
		t.Fatal(err)
	}
	plan, err := l.eng.Plan(ctx, l.src, vault, nil)
	if err != nil {
		t.Fatal(err)
	}
	approveN(t, l.bio, 1)
	if err := l.eng.Install(ctx, plan, installer.Choices{}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := l.eng.PluginEvent(ctx, vault, "azure-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "azure-sign-in"}); err != nil {
		t.Fatal(err)
	}
	azWait(t, "the sign-in in "+vault, func() bool {
		view, err := l.eng.PluginView(ctx, vault, "azure-cli")
		return err == nil && strings.Contains(string(view), "Signed in to Azure")
	})
}

func (l azLab) toggle(t *testing.T, vault string, on bool) {
	t.Helper()
	if on {
		approveN(t, l.bio, 1)
	}
	if _, err := l.eng.PluginEvent(context.Background(), vault, "azure-cli", protocol.UIParams{Kind: protocol.UIToggle, ID: "az-on-mac", On: &on}); err != nil {
		t.Fatal(err)
	}
}

func (l azLab) exported(vault, name string) string {
	raw, _ := os.ReadFile(filepath.Join(l.root, "exports", "azure-cli", "az", vault, name))
	return string(raw)
}

func azWait(t *testing.T, what string, fn func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); !fn(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("waited too long for %s", what)
		}
	}
}

// az in Terminal is a switch of its own in each vault: on in prod, dev
// exports nothing. With both on, off in prod ends prod only.
func TestEngineSwitchIsPerVault(t *testing.T) {
	l := newAZLab(t)
	l.addVault(t, "prod")
	l.addVault(t, "dev")
	// az asks the vault's proxy for a sign-in page, with what the vault
	// exported while it was on.
	client := func(vault string) *http.Client {
		t.Helper()
		if !strings.Contains(l.exported(vault, "msal_token_cache.json"), "cv-placeholder-") {
			t.Fatalf("%s has an address and no placeholders", vault)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(l.exported(vault, "ca.pem"))) {
			t.Fatalf("no certificate from %s", vault)
		}
		proxy, err := url.Parse(strings.TrimSpace(l.exported(vault, "proxy")))
		if err != nil {
			t.Fatal(err)
		}
		return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}}
	}
	answers := func(c *http.Client) bool {
		resp, err := c.Get("https://login.microsoftonline.com/common/discovery/instance?api-version=1.1")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	silent := func(vault string) {
		t.Helper()
		for _, name := range []string{"proxy", "ca.pem", "azureProfile.json", "msal_token_cache.json"} {
			if got := l.exported(vault, name); got != "" {
				t.Fatalf("%s is off and its %s holds %q", vault, name, got)
			}
		}
	}

	l.toggle(t, "prod", true)
	azWait(t, "prod to export its files", func() bool { return l.exported("prod", "proxy") != "" })
	prod := client("prod")
	if !answers(prod) {
		t.Fatal("switched on, prod does not answer az")
	}
	silent("dev")

	l.toggle(t, "dev", true)
	azWait(t, "dev to export its files", func() bool { return l.exported("dev", "proxy") != "" })
	dev := client("dev")
	if !answers(dev) || !answers(prod) {
		t.Fatal("both on, one of them does not answer az")
	}

	l.toggle(t, "prod", false)
	silent("prod")
	if answers(prod) {
		t.Fatal("switched off, prod still answers az")
	}
	if !answers(dev) || l.exported("dev", "proxy") == "" {
		t.Fatal("prod was switched off and dev stopped too")
	}
}

// Azure CLI and Kubernetes in one vault, through the real supervisor: the
// Kubernetes plugin lists and takes an AKS cluster from Azure CLI, with
// the kubeconfig az writes (a kubelogin sign-in). A request on the
// Kubernetes channel then gets its token from Azure CLI, which runs
// kubelogin itself; the Kubernetes plugin runs no sign-in command.
func TestEngineAzureSignsInForItsClusterInKubernetes(t *testing.T) {
	kube := buildKubernetes(t)
	l := newAZLab(t, kube)
	ctx := context.Background()
	// What az aks get-credentials writes for the cluster the fake hosts.
	kubeconfig := fmt.Sprintf(`apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: %s
    server: https://%s:443
  name: aks-prod
contexts:
- context:
    cluster: aks-prod
    user: clusterUser_rg-prod_aks-prod
  name: aks-prod
current-context: aks-prod
kind: Config
preferences: {}
users:
- name: clusterUser_rg-prod_aks-prod
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      args:
      - get-token
      - --login
      - devicecode
      - --server-id
      - 6dae42f8-4368-4678-94ff-3960e28e3630
      command: kubelogin
      env: null
`, base64.StdEncoding.EncodeToString(l.inet.CACertPEM()), inetfake.AKSHost)
	if err := os.WriteFile(filepath.Join(l.bin, "aks-kubeconfig.yaml"), []byte(kubeconfig), 0o600); err != nil {
		t.Fatal(err)
	}

	l.addVault(t, "prod")
	plan, err := l.eng.Plan(ctx, installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/kubernetes"},
		Folder: &releases.LocalFolder{Dir: kube.dist},
	}, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	approveN(t, l.bio, 1)
	if err := l.eng.Install(ctx, plan, installer.Choices{}, ""); err != nil {
		t.Fatal(err)
	}
	kubeEvent := func(ev protocol.UIParams) string {
		t.Helper()
		v, err := l.eng.PluginEvent(ctx, "prod", "kubernetes", ev)
		if err != nil {
			t.Fatal(err)
		}
		return string(v)
	}
	var view string
	waitView := func(what string, ok func(v string) bool) {
		t.Helper()
		azWait(t, what, func() bool {
			v, err := l.eng.PluginView(ctx, "prod", "kubernetes")
			view = string(v)
			return err == nil && ok(view)
		})
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("last Kubernetes view: %s", view)
		}
	})

	// Azure CLI lists the cluster and hands over its kubeconfig. kubelogin
	// is not in the vault yet: the cluster is still taken.
	kubeEvent(protocol.UIParams{Kind: protocol.UIClick, ID: "add-clusters"})
	waitView("the cluster in the picker", func(v string) bool { return strings.Contains(v, "aks-prod") })
	at := strings.Index(view, `"cluster":"aks-prod"`)
	id := strings.Index(view[at:], `"id":"`)
	if id < 0 {
		t.Fatalf("the picker's row has no id: %s", view)
	}
	row := view[at+id+len(`"id":"`):]
	row = row[:strings.Index(row, `"`)]
	kubeEvent(protocol.UIParams{Kind: protocol.UISelect, ID: "add-table", Rows: []string{row}})
	approveN(t, l.bio, 1) // the cluster's address
	kubeEvent(protocol.UIParams{Kind: protocol.UIClick, ID: "add-picked"})
	waitView("the cluster in the vault", func(v string) bool {
		return strings.Contains(v, `"cluster":"aks-prod"`) && !strings.Contains(v, "Adding 1 cluster") && strings.Contains(v, "clusters in prod")
	})

	// Without kubelogin the status line gives Azure CLI's own reason, and
	// so does a request; the cluster is sent nothing.
	const missing = "kubelogin is missing: add it from the Azure CLI tab"
	if view = kubeEvent(protocol.UIParams{Kind: protocol.UIOpen}); !strings.Contains(view, "aks-prod: "+missing) {
		t.Fatalf("the status line does not give the provider's reason: %s", view)
	}
	cli, addr := kubeChannel(t, l.root, "prod")
	get := func() (int, string) {
		t.Helper()
		resp, err := cli.Get(addr + "/aks-prod/api/v1/namespaces")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	if code, body := get(); code != http.StatusBadGateway || strings.TrimSpace(body) != missing {
		t.Fatalf("without kubelogin: %d %s", code, body)
	}

	// kubelogin added: the request gets its token through Azure CLI, which
	// ran kubelogin, which asked az. The fake cluster takes only that token.
	if err := copyFileMode(l.standin, filepath.Join(l.bin, "kubelogin")); err != nil {
		t.Fatal(err)
	}
	if code, body := get(); code != http.StatusOK || !strings.Contains(body, "default") {
		t.Fatalf("with kubelogin: %d %s", code, body)
	}
	if view = kubeEvent(protocol.UIParams{Kind: protocol.UIOpen}); strings.Contains(view, "kubelogin") {
		t.Fatalf("the status line still names a problem: %s", view)
	}
	// The token is kept in the vault: not in what the Mac gets.
	exported, _ := os.ReadFile(filepath.Join(l.root, "exports", "kubernetes", "kube", "prod.config"))
	if !strings.Contains(string(exported), "prod/aks-prod") || strings.Contains(string(exported), labAKSToken) || strings.Contains(string(exported), "kubelogin") {
		t.Fatalf("the kubeconfig for the Mac:\n%s", exported)
	}

	// Each call between the two plugins is in the audit log, the sign-in
	// among them.
	azWait(t, "the audit entries", func() bool {
		entries, err := l.eng.Audit("prod", audit.Filter{})
		if err != nil {
			return false
		}
		seen := map[string]bool{}
		for _, e := range entries {
			if e.Kind == "integration.call" && e.Plugin == "kubernetes" && e.Fields["to"] == "azure-cli" {
				seen[e.Fields["call"]] = true
			}
		}
		return seen["cv/kubernetes/v1/cluster-list"] && seen["cv/kubernetes/v1/kubeconfig"] && seen["cv/kubernetes/v1/kube-credential"]
	})

	// The token went from Azure CLI's daemon to kubed through the vault's
	// relay. It is written nowhere on the way: not in the audit log, the
	// app's log, the network activity, or any file of the app or the vault.
	noToken := func(when string) {
		t.Helper()
		var said bytes.Buffer
		entries, err := l.eng.Audit("prod", audit.Filter{})
		if err != nil || len(entries) == 0 {
			t.Fatalf("audit: %d entries, %v", len(entries), err)
		}
		activity, err := l.eng.Activity("prod", time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []any{entries, l.eng.Logs(), activity} {
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			said.Write(raw)
		}
		files := 0
		for _, dir := range []string{l.root, l.disk} {
			_ = filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
				if err == nil && e.Type().IsRegular() {
					if body, err := os.ReadFile(path); err == nil {
						files++
						said.WriteString("\n" + path + "\n")
						said.Write(body)
					}
				}
				return nil
			})
		}
		if files == 0 || !bytes.Contains(said.Bytes(), []byte("kube-credential")) {
			t.Fatalf("%s: looked at %d files and found no trace of the call at all", when, files)
		}
		if at := bytes.Index(said.Bytes(), []byte(labAKSToken)); at >= 0 {
			t.Fatalf("%s: the token is written down: ...%s...", when, said.Bytes()[max(0, at-300):at+len(labAKSToken)])
		}
	}
	noToken("after the first sign-in")

	// The same cluster as an earlier Kubernetes plugin kept it: the file
	// az wrote, whole, and a record without the plugin that signs in. After
	// the update (here: a lock, the old files, an unlock) it works with
	// nothing to do, and Azure CLI is recorded for it.
	if err := l.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	var record string
	_ = filepath.WalkDir(l.disk, func(path string, e fs.DirEntry, err error) error {
		if err == nil && e.Name() == "clusters.json" {
			record = path
		}
		return nil
	})
	raw, err := os.ReadFile(record)
	if err != nil || !strings.Contains(string(raw), `"signIn": "azure-cli"`) {
		t.Fatalf("the cluster's record before: %v\n%s", err, raw)
	}
	var doc struct {
		Clusters []map[string]any `json:"clusters"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Clusters) != 1 {
		t.Fatalf("clusters.json: %v\n%s", err, raw)
	}
	delete(doc.Clusters[0], "signIn")
	delete(doc.Clusters[0], "signInExec")
	doc.Clusters[0]["aad"] = true
	old, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(record, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(record), "kube", "aks-prod.kubeconfig"), []byte(kubeconfig), 0o600); err != nil {
		t.Fatal(err)
	}
	approveN(t, l.bio, 1)
	if err := l.eng.Unlock(ctx, "prod", "unlock prod again", 0); err != nil {
		t.Fatal(err)
	}
	azWait(t, "the stored cluster to answer after the unlock", func() bool {
		cli, addr = kubeChannel(t, l.root, "prod")
		resp, err := cli.Get(addr + "/aks-prod/api/v1/namespaces")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode == http.StatusOK && strings.Contains(string(body), "default")
	})
	azWait(t, "Azure CLI to be recorded for the stored cluster", func() bool {
		raw, err := os.ReadFile(record)
		return err == nil && strings.Contains(string(raw), `"signIn": "azure-cli"`) && strings.Contains(string(raw), `"signInExec"`)
	})
	noToken("after the stored cluster's sign-in")
}

// kubeChannel is a client for the Kubernetes plugin's channel on the Mac.
func kubeChannel(t *testing.T, root, vault string) (*http.Client, string) {
	t.Helper()
	base := filepath.Join(root, "channels", vault, "kubernetes", "kubectl")
	port, err := os.ReadFile(filepath.Join(base, "port"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(filepath.Join(base, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("the channel's certificate cannot be read")
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(base, "cert.pem"), filepath.Join(base, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}},
		Timeout:   20 * time.Second,
	}, "https://127.0.0.1:" + strings.TrimSpace(string(port))
}

func TestEngineAzureCLIFlow(t *testing.T) {
	l := newAZLab(t)
	eng, bio, root, src := l.eng, l.bio, l.root, l.src
	approveN(t, bio, 1)
	if _, err := eng.CreateVault(context.Background(), "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	approveN(t, bio, 1)
	if err := eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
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

	// A sign-out, and switching off, end what was exported before. The next
	// files are others, which is how az's folder on the Mac gets them.
	event := func(ev protocol.UIParams) string {
		t.Helper()
		v, err := eng.PluginEvent(context.Background(), "prod", "azure-cli", ev)
		if err != nil {
			t.Fatal(err)
		}
		return string(v)
	}
	first := exported("msal_token_cache.json")
	event(protocol.UIParams{Kind: protocol.UIClick, ID: "azure-sign-out"})
	if exported("msal_token_cache.json") != "" {
		t.Fatal("signed out, the files for az on the Mac are still there")
	}
	event(protocol.UIParams{Kind: protocol.UIClick, ID: "azure-sign-in"})
	for deadline := time.Now().Add(5 * time.Second); exported("msal_token_cache.json") == "" && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, err := eng.PluginView(context.Background(), "prod", "azure-cli"); err != nil {
			t.Fatal(err)
		}
	}
	second := exported("msal_token_cache.json")
	if !strings.Contains(second, "cv-placeholder-") || second == first {
		t.Fatal("after a sign-out and a new sign-in the placeholder is the same")
	}
	off := false
	event(protocol.UIParams{Kind: protocol.UIToggle, ID: "az-on-mac", On: &off})
	if exported("msal_token_cache.json") != "" || exported("proxy") != "" {
		t.Fatal("switched off, the files for az on the Mac are still there")
	}
	approveN(t, bio, 1)
	event(protocol.UIParams{Kind: protocol.UIToggle, ID: "az-on-mac", On: &on})
	third := exported("msal_token_cache.json")
	if !strings.Contains(third, "cv-placeholder-") || third == second {
		t.Fatal("switched off and on, the placeholder is the same")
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

	// A lock ends nothing: az's folder on the Mac is still good.
	approveN(t, bio, 1)
	if err := eng.Unlock(context.Background(), "prod", "unlock prod again", 0); err != nil {
		t.Fatal(err)
	}
	if exported("msal_token_cache.json") != third {
		t.Fatal("after an unlock the placeholder is another one")
	}
	resp, err = mac.Get("https://login.microsoftonline.com/common/discovery/instance?api-version=1.1")
	if err != nil {
		t.Fatalf("after an unlock: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("after an unlock: %s", resp.Status)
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
