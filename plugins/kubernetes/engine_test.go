//go:build fakes

package kubernetes_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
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

type pubDNS struct{}

func (pubDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}}, nil
}

type nopUnlock struct{}

func (nopUnlock) Unlock(context.Context, []byte) error { return nil }

// pluginMerge is what plugin.wasm's merge makes of the vaults' files.
func pluginMerge(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	p := loadPlugin(t, buildPluginWasm(t), newFakeHost().handle)
	enc := map[string]string{}
	for vault, body := range files {
		enc[vault] = base64.StdEncoding.EncodeToString(body)
	}
	params, err := json.Marshal(protocol.MergeParams{Files: enc})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := p.Call(context.Background(), protocol.MethodMerge, params)
	if err != nil {
		t.Fatal(err)
	}
	var res protocol.MergeResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	body, err := protocol.DecodeContent(res.ContentBase64)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestEngineKubernetesFlow(t *testing.T) {
	requireWasip1(t)
	root := moduleRoot(t)
	dist := t.TempDir()
	runMakeDist(t, root, dist)
	// Install the real dist, including the shared kube/config export, which
	// lists every vault's contexts.

	kubed := filepath.Join(t.TempDir(), "kubed")
	build := exec.Command("go", "build", "-trimpath", "-o", kubed, "./kubed")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build kubed: %v\n%s", err, out)
	}

	standinDir := t.TempDir()
	standin := filepath.Join(standinDir, "standin")
	sb := exec.Command("go", "build", "-trimpath", "-o", standin, "./testdata/standin")
	sb.Dir = root
	if out, err := sb.CombinedOutput(); err != nil {
		t.Fatalf("build standin: %v\n%s", err, out)
	}
	for _, name := range []string{"kubectl", "az", "doctl", "linode-cli"} {
		if err := copyFile(filepath.Join(standinDir, name), standin, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	kubeSrv, err := toolfake.NewKubernetes([]toolfake.KubeBinary{{
		Version: "1.39.2",
		Arch:    runtime.GOARCH,
		Body:    []byte("kubectl-standin"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kubeSrv.Close)

	dataRoot, err := os.MkdirTemp("/tmp", "cvk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dataRoot) })

	bio := biofake.New()
	pr := promptfake.New()
	enc := sealfake.New(bridge{a: bio})
	hyper := vmfake.New()
	inet, err := inetfake.Start(inetfake.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })

	caFile := filepath.Join(dataRoot, "fake-ca.pem")
	if err := os.WriteFile(caFile, inet.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)
	t.Setenv("PATH", standinDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	kubeconfig := aksKubeconfig(inetfake.AKSHost, inetfake.DefaultAKSToken, inet.CACertPEM())
	if err := os.WriteFile(filepath.Join(standinDir, "kubeconfig.yaml"), []byte(kubeconfig), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := hyper.SetGuest(func(g vmfake.GuestEnv) {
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
	}); err != nil {
		t.Fatal(err)
	}

	eng, err := engine.New(engine.Config{
		Root:        dataRoot,
		Approver:    bio,
		Sealer:      enc,
		Hypervisor:  hyper,
		Prompt:      pr,
		DialContext: dialInet(inet),
		Resolver:    pubDNS{},
		Sources:     &toolsrc.Resolver{KubeBase: kubeSrv.URL},
		Arch:        runtime.GOARCH,
		DaemonFile: func(plugin, daemonName, installed string) (string, error) {
			if plugin == "kubernetes" && daemonName == "kubed" {
				return kubed, nil
			}
			return installed, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	approve := func(n int) {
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
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/kubernetes"},
		Folder: &releases.LocalFolder{Dir: dist},
	}
	plan, err := eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	approve(1)
	if err := eng.Install(context.Background(), plan, installer.Choices{}, "Add Kubernetes to vault prod."); err != nil {
		t.Fatal(err)
	}

	view, err := eng.PluginView(context.Background(), "prod", "kubernetes")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "Add clusters") {
		t.Fatalf("view %s", view)
	}

	view, err = eng.PluginEvent(context.Background(), "prod", "kubernetes", protocol.UIParams{Kind: protocol.UIClick, ID: "add-clusters"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "Asking the plugins") {
		t.Fatalf("discover busy %s", view)
	}
	// Kubernetes alone: no plugin in the vault lists clusters, so the
	// picker says so. Providers are covered by itest (Azure CLI plus
	// Kubernetes) and the real-VM tier.
	waitUntil(t, func() bool {
		v, err := eng.PluginView(context.Background(), "prod", "kubernetes")
		return err == nil && strings.Contains(string(v), "No plugin in this vault lists clusters")
	})
	if _, err := eng.PluginEvent(context.Background(), "prod", "kubernetes", protocol.UIParams{Kind: protocol.UIClick, ID: "cancel-add"}); err != nil {
		t.Fatal(err)
	}

	approve(1) // askHosts for aks-prod
	prodFile := base64.StdEncoding.EncodeToString([]byte(kubeconfig))
	if _, err := eng.PluginEvent(context.Background(), "prod", "kubernetes", protocol.UIParams{
		Kind:          protocol.UIFile,
		ID:            "import-kubeconfig",
		Name:          "aks-prod.kubeconfig",
		ContentBase64: &prodFile,
	}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		v, err := eng.PluginView(context.Background(), "prod", "kubernetes")
		return err == nil && strings.Contains(string(v), "aks-prod") && !strings.Contains(string(v), "Importing kubeconfig")
	})
	view, err = eng.PluginView(context.Background(), "prod", "kubernetes")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "aks-prod") {
		t.Fatalf("after add %s", view)
	}

	exportPath := filepath.Join(dataRoot, "exports", "kubernetes", "kube", "prod.config")
	exported, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatalf("export missing: %v\nview %s", err, view)
	}
	if !strings.Contains(string(exported), "prod/aks-prod") {
		t.Fatalf("export names %s", exported)
	}
	if strings.Contains(string(exported), inetfake.DefaultAKSToken) {
		t.Fatal("exported kubeconfig contains the cluster token")
	}

	addr, ca, cert, key := channelFiles(dataRoot, "prod")
	cli := tlsClient(t, ca, cert, key)
	resp, err := cli.Get(addr + "/aks-prod/api/v1/namespaces")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "default") {
		t.Fatalf("channel status %d body %s", resp.StatusCode, body)
	}

	if err := inet.SetCloseMidStream(inetfake.ServiceAKS, true); err != nil {
		t.Fatal(err)
	}
	wresp, err := cli.Get(addr + "/aks-prod/api/v1/namespaces/" + inetfake.AKSNamespace + "/pods?watch=true")
	if err != nil {
		t.Fatal(err)
	}
	wbody, _ := io.ReadAll(wresp.Body)
	wresp.Body.Close()
	if !strings.Contains(string(wbody), "ADDED") && !strings.Contains(string(wbody), inetfake.AKSPodName) {
		t.Fatalf("watch body %s", wbody)
	}
	_ = inet.SetCloseMidStream(inetfake.ServiceAKS, false)

	if err := inet.SetRejectTokens(inetfake.ServiceAKS, true); err != nil {
		t.Fatal(err)
	}
	bad, err := cli.Get(addr + "/aks-prod/api/v1/namespaces")
	if err != nil {
		t.Fatal(err)
	}
	badBody, _ := io.ReadAll(bad.Body)
	bad.Body.Close()
	if bad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token status %d body %s", bad.StatusCode, badBody)
	}
	_ = inet.SetRejectTokens(inetfake.ServiceAKS, false)

	approve(1) // creating a second vault asks Touch ID to use the recovery key
	if _, err := eng.CreateVault(context.Background(), "dev", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	approve(1)
	if err := eng.Unlock(context.Background(), "dev", "unlock dev", 0); err != nil {
		t.Fatal(err)
	}
	plan, err = eng.Plan(context.Background(), src, "dev", nil)
	if err != nil {
		t.Fatal(err)
	}
	approve(1)
	if err := eng.Install(context.Background(), plan, installer.Choices{}, "Add Kubernetes to vault dev."); err != nil {
		t.Fatal(err)
	}
	file := base64.StdEncoding.EncodeToString([]byte(kubeconfig))
	approve(1)
	view, err = eng.PluginEvent(context.Background(), "dev", "kubernetes", protocol.UIParams{
		Kind:          protocol.UIFile,
		ID:            "import-kubeconfig",
		Name:          "aks.kubeconfig",
		ContentBase64: &file,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "Importing kubeconfig") {
		t.Fatalf("import busy %s", view)
	}
	waitUntil(t, func() bool {
		b, err := os.ReadFile(filepath.Join(dataRoot, "exports", "kubernetes", "kube", "dev.config"))
		if err != nil || !strings.Contains(string(b), "dev/") {
			return false
		}
		shared, err := os.ReadFile(filepath.Join(dataRoot, "exports", "kubernetes", "kube", "config"))
		return err == nil && strings.Contains(string(shared), "prod/aks-prod") && strings.Contains(string(shared), "dev/")
	})
	devExport, err := os.ReadFile(filepath.Join(dataRoot, "exports", "kubernetes", "kube", "dev.config"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(devExport), "dev/") {
		t.Fatalf("dev export %s", devExport)
	}
	prodAgain, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prodAgain), "prod/aks-prod") || !strings.Contains(string(devExport), "dev/") {
		t.Fatalf("two vault exports prod=%s dev=%s", prodAgain, devExport)
	}
	shared, err := os.ReadFile(filepath.Join(dataRoot, "exports", "kubernetes", "kube", "config"))
	if err != nil {
		t.Fatalf("shared export missing: %v", err)
	}
	if !strings.Contains(string(shared), "prod/aks-prod") || !strings.Contains(string(shared), "dev/") {
		t.Fatalf("shared export %s", shared)
	}
	// The app writes the shared file itself. It is the file the plugin's own
	// merge, which earlier versions of the app call, makes of the same two.
	if merged := pluginMerge(t, map[string][]byte{"prod": prodAgain, "dev": devExport}); string(merged) != string(shared) {
		t.Fatalf("the app wrote\n%s\nthe plugin's merge makes\n%s", shared, merged)
	}

	// The shared kubeconfig lists a vault only while it is unlocked and its
	// switch is on; the vault's own file always keeps its clusters.
	sharedPath := filepath.Join(dataRoot, "exports", "kubernetes", "kube", "config")
	devPath := filepath.Join(dataRoot, "exports", "kubernetes", "kube", "dev.config")
	sharedHasDev := func() bool {
		b, err := os.ReadFile(sharedPath)
		return err == nil && strings.Contains(string(b), "dev/")
	}
	devStarts := func(state string) bool {
		b, err := os.ReadFile(devPath)
		return err == nil && strings.HasPrefix(string(b), "# cv-shared: "+state+"\n") && strings.Contains(string(b), "dev/")
	}
	if !devStarts("open") {
		b, _ := os.ReadFile(devPath)
		t.Fatalf("dev's file before lock:\n%s", b)
	}
	if err := eng.Lock("dev"); err != nil {
		t.Fatal(err)
	}
	if sharedHasDev() || !devStarts("locked") {
		b, _ := os.ReadFile(sharedPath)
		d, _ := os.ReadFile(devPath)
		t.Fatalf("after locking dev, shared:\n%s\ndev:\n%s", b, d)
	}
	if b, _ := os.ReadFile(sharedPath); !strings.Contains(string(b), "prod/aks-prod") {
		t.Fatalf("prod dropped from shared when dev locked:\n%s", b)
	}
	approve(1)
	if err := eng.Unlock(context.Background(), "dev", "unlock dev again", 0); err != nil {
		t.Fatal(err)
	}
	// The fake vault keeps no plugin data across a lock (a real vault does,
	// on its disk): import dev's cluster again. Its address is still allowed.
	if _, err := eng.PluginEvent(context.Background(), "dev", "kubernetes", protocol.UIParams{
		Kind: protocol.UIFile, ID: "import-kubeconfig", Name: "aks.kubeconfig", ContentBase64: &file,
	}); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && !(sharedHasDev() && devStarts("open")); {
		time.Sleep(50 * time.Millisecond)
	}
	if !(sharedHasDev() && devStarts("open")) {
		b, _ := os.ReadFile(sharedPath)
		d, _ := os.ReadFile(devPath)
		v, _ := eng.PluginView(context.Background(), "dev", "kubernetes")
		t.Fatalf("after unlocking dev again, shared:\n%s\ndev:\n%.300s\nview %.400s", b, d, v)
	}
	off, on := false, true
	if v, err := eng.PluginEvent(context.Background(), "dev", "kubernetes", protocol.UIParams{Kind: protocol.UIToggle, ID: "shared-kube", On: &off}); err != nil {
		t.Fatal(err)
	} else if !strings.Contains(string(v), `"id":"shared-kube"`) {
		t.Fatalf("no shared switch after toggling: %s", v)
	}
	waitUntil(t, func() bool { return !sharedHasDev() && devStarts("off") })
	if _, err := eng.PluginEvent(context.Background(), "dev", "kubernetes", protocol.UIParams{Kind: protocol.UIToggle, ID: "shared-kube", On: &on}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return sharedHasDev() && devStarts("open") })

	// Removing the cluster drops its address rule, with no prompt, so a
	// re-add would ask Touch ID again.
	hasHost := func() bool {
		list, err := eng.Rules("prod")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range list {
			if strings.HasPrefix(r.Host, strings.ToLower(inetfake.AKSHost)+":") && slices.Contains(r.Plugins, "kubernetes") {
				return true
			}
		}
		return false
	}
	if !hasHost() {
		t.Fatal("no rule for the cluster's address after adding it")
	}
	if _, err := eng.PluginEvent(context.Background(), "prod", "kubernetes", protocol.UIParams{Kind: protocol.UISelect, ID: "clusters", Rows: []string{"aks-prod"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.PluginEvent(context.Background(), "prod", "kubernetes", protocol.UIParams{Kind: protocol.UIClick, ID: "remove-clusters"}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return !hasHost() })

	// A kubeconfig that turns the check of the server's certificate off:
	// the approval of its address says so, and only then is it used.
	unchecked := strings.Replace(kubeconfig, "    certificate-authority-data: "+base64.StdEncoding.EncodeToString(inet.CACertPEM())+"\n", "    insecure-skip-tls-verify: true\n", 1)
	unchecked = strings.ReplaceAll(unchecked, ": aks-prod\n", ": lab\n") // the names, not the address
	if !strings.Contains(unchecked, "insecure-skip-tls-verify: true") || !strings.Contains(unchecked, "- name: lab\n") {
		t.Fatalf("fixture:\n%s", unchecked)
	}
	uncheckedFile := base64.StdEncoding.EncodeToString([]byte(unchecked))
	importUnchecked := func() {
		t.Helper()
		if _, err := eng.PluginEvent(context.Background(), "prod", "kubernetes", protocol.UIParams{
			Kind: protocol.UIFile, ID: "import-kubeconfig", Name: "lab.kubeconfig", ContentBase64: &uncheckedFile,
		}); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, func() bool {
			v, err := eng.PluginView(context.Background(), "prod", "kubernetes")
			return err == nil && !strings.Contains(string(v), "Importing kubeconfig")
		})
	}
	approve(1)
	importUnchecked()
	asked := bio.Requests()
	if last := asked[len(asked)-1].Reason; !strings.Contains(last, "Server certificate NOT checked. Add cluster lab") {
		t.Fatalf("the approval said %q", last)
	}
	resp, err = cli.Get(addr + "/lab/api/v1/namespaces")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the approved cluster answers %d %s", resp.StatusCode, body)
	}
	// The same file again: its address is allowed now, so the vault asks
	// nothing and nothing would show the warning. The second cluster is
	// taken out again and the tab says why.
	prompts := len(bio.Requests())
	importUnchecked()
	view, err = eng.PluginView(context.Background(), "prod", "kubernetes")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "Not imported: lab-2: its server certificate is not checked, and its address is already allowed") || len(bio.Requests()) != prompts {
		t.Fatalf("asked %d more times; view %s", len(bio.Requests())-prompts, view)
	}
	resp, err = cli.Get(addr + "/lab-2/api/v1/namespaces")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("the cluster that was taken out answers %d", resp.StatusCode)
	}

	if err := eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Get(addr + "/aks-prod/api/v1/namespaces"); err == nil {
		t.Fatal("channel worked after lock")
	}
}

func waitUntil(t *testing.T, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out")
}

func dialInet(inet *inetfake.Internet) engine.DialContext {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, ok := egress.DialHost(ctx)
		if !ok {
			return nil, fmt.Errorf("missing dial host for %s", address)
		}
		return inet.DialContext(ctx, network, net.JoinHostPort(host, "443"))
	}
}

func aksKubeconfig(host, token string, ca []byte) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: aks-prod
  cluster:
    certificate-authority-data: %s
    server: https://%s
contexts:
- name: aks-prod
  context:
    cluster: aks-prod
    user: aks-prod
current-context: aks-prod
users:
- name: aks-prod
  user:
    token: %s
`, base64.StdEncoding.EncodeToString(ca), host, token)
}

func channelFiles(root, vault string) (addr, ca, cert, key string) {
	base := filepath.Join(root, "channels", vault, "kubernetes", "kubectl")
	port, _ := os.ReadFile(filepath.Join(base, "port"))
	return "https://127.0.0.1:" + strings.TrimSpace(string(port)),
		filepath.Join(base, "ca.pem"),
		filepath.Join(base, "cert.pem"),
		filepath.Join(base, "key.pem")
}

func tlsClient(t *testing.T, ca, cert, key string) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pemBytes, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("ca pem")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:      pool,
			Certificates: []tls.Certificate{pair},
			MinVersion:   tls.VersionTLS12,
		}},
		Timeout: 8 * time.Second,
	}
}

func copyFile(dst, src string, mode os.FileMode) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, mode)
}
