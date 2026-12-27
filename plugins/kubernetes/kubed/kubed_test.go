package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
	cases := []struct {
		name    string
		env     map[string]string
		wantErr string
	}{
		{
			name: "ok",
			env: map[string]string{
				"CV_VAULT":                  "prod",
				"CV_CONTROL_SOCKET":         "/tmp/c.sock",
				"CV_CHANNEL_KUBECTL_SOCKET": "/tmp/k.sock",
				"CV_DATA_DIR":               "/tmp/kube-data",
			},
		},
		{name: "missing vault", env: map[string]string{"CV_CONTROL_SOCKET": "c", "CV_CHANNEL_KUBECTL_SOCKET": "k", "CV_DATA_DIR": "d"}, wantErr: "CV_VAULT"},
		{name: "missing control", env: map[string]string{"CV_VAULT": "prod", "CV_CHANNEL_KUBECTL_SOCKET": "k", "CV_DATA_DIR": "d"}, wantErr: "CV_CONTROL_SOCKET"},
		{name: "missing kubectl", env: map[string]string{"CV_VAULT": "prod", "CV_CONTROL_SOCKET": "c", "CV_DATA_DIR": "d"}, wantErr: "CV_CHANNEL_KUBECTL_SOCKET"},
		{name: "missing data", env: map[string]string{"CV_VAULT": "prod", "CV_CONTROL_SOCKET": "c", "CV_CHANNEL_KUBECTL_SOCKET": "k"}, wantErr: "CV_DATA_DIR"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := configFromEnv(func(k string) string { return tc.env[k] })
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err=%v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseKubeconfig(t *testing.T) {
	t.Parallel()
	raw := sampleKubeconfig("https://aks.example:443", "tok-1", "")
	got, err := parseKubeconfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got.Server != "https://aks.example:443" || got.Token != "tok-1" {
		t.Fatalf("%+v", got)
	}
	host, err := askHostFromServer(got.Server)
	if err != nil || host != "aks.example" {
		t.Fatalf("host %q %v", host, err)
	}
}

func TestHandleRPCUnknown(t *testing.T) {
	t.Parallel()
	d := &daemon{cfg: config{Vault: "prod"}, run: &fakeRunner{}}
	got := d.handleRPC([]byte(`{"jsonrpc":"2.0","id":2,"method":"nope"}`))
	var resp rpcResponse
	if err := json.Unmarshal(got, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Error == nil || resp.Error.Code != codeMethodNotFound {
		t.Fatalf("%s", got)
	}
}

// fakeIntegrations plays three provider plugins in the vault.
type fakeIntegrations struct {
	mu    sync.Mutex
	kube  string
	calls []string
	// linodeNote makes Linode signed in with no clusters and this note.
	linodeNote string
}

func (f *fakeIntegrations) Providers(ctx context.Context, call string) ([]provider, error) {
	return []provider{{Plugin: "azure-cli", Title: "Azure CLI"}, {Plugin: "digitalocean", Title: "DigitalOcean"}, {Plugin: "linode", Title: "Linode"}}, nil
}

func (f *fakeIntegrations) Call(ctx context.Context, to, call string, params, out any) error {
	f.mu.Lock()
	raw, _ := json.Marshal(params)
	f.calls = append(f.calls, to+" "+call+" "+string(raw))
	f.mu.Unlock()
	var answer any
	switch call {
	case callClusterList:
		switch to {
		case "azure-cli":
			answer = map[string]any{"signedIn": true, "clusters": []map[string]string{
				{"id": "sub-a:rg-prod:aks-prod", "name": "aks-prod", "group": "Subscription A", "location": "eastus", "version": "1.31"},
				{"id": "sub-b:rg-stage:aks-staging", "name": "aks-staging", "group": "Subscription B", "location": "westus"},
			}}
		case "digitalocean":
			answer = map[string]any{"signedIn": true, "clusters": []map[string]string{
				{"id": "5f1c9d2e-0000-4000-8000-000000000d00", "name": "doks-1", "location": "nyc1"},
			}}
		case "linode":
			answer = map[string]any{"signedIn": false, "clusters": []any{}}
			if f.linodeNote != "" {
				answer = map[string]any{"signedIn": true, "clusters": []any{}, "note": f.linodeNote}
			}
		}
	case callKubeconfig:
		answer = map[string]string{"kubeconfig": f.kube}
	default:
		return fmt.Errorf("unexpected call %s", call)
	}
	b, _ := json.Marshal(answer)
	return json.Unmarshal(b, out)
}

func TestDiscoverAsksProviders(t *testing.T) {
	in := &fakeIntegrations{}
	doc := discover(context.Background(), in, "", map[string]bool{"azure-cli|sub-a:rg-prod:aks-prod": true})
	groups := map[string]int{}
	for _, c := range doc.Clusters {
		groups[c.Group]++
	}
	if groups["Azure CLI · Subscription A"] != 1 || groups["Azure CLI · Subscription B"] != 1 || groups["DigitalOcean"] != 1 {
		t.Fatalf("groups %v clusters %+v", groups, doc.Clusters)
	}
	if len(doc.Sources) != 3 {
		t.Fatalf("sources %+v", doc.Sources)
	}
	for _, s := range doc.Sources {
		if s.Plugin == "linode" && s.SignedIn {
			t.Fatal("linode should be signed out")
		}
		if s.Plugin == "azure-cli" && (s.Count != 2 || !s.SignedIn) {
			t.Fatalf("azure source %+v", s)
		}
	}
	for _, c := range doc.Clusters {
		if c.ID == "azure-cli|sub-a:rg-prod:aks-prod" && !c.InVault {
			t.Fatal("cluster already in the vault not marked")
		}
	}
	only := discover(context.Background(), in, "digitalocean", nil)
	if len(only.Sources) != 1 || len(only.Clusters) != 1 || only.Clusters[0].Provider != "digitalocean" {
		t.Fatalf("from digitalocean only: %+v", only)
	}
}

// A provider that is signed in but may not list clusters (a Linode token
// without Kubernetes access) shows as signed in, with none, and its note.
func TestDiscoverKeepsProviderNote(t *testing.T) {
	const note = "This Linode token can't read Kubernetes clusters."
	in := &fakeIntegrations{linodeNote: note}
	doc := discover(context.Background(), in, "linode", nil)
	if len(doc.Sources) != 1 || len(doc.Clusters) != 0 {
		t.Fatalf("doc %+v", doc)
	}
	if s := doc.Sources[0]; !s.SignedIn || s.Count != 0 || s.Error != "" || s.Note != note {
		t.Fatalf("linode source %+v", s)
	}
}

func TestAddImportRemoveAndMode(t *testing.T) {
	kube := sampleKubeconfig("https://aks.example:443", "secret-token", "")
	run := azureDOLinodeRunner(t, kube)
	in := &fakeIntegrations{kube: kube}
	cfg, cancel, errc := startDaemonWith(t, "prod", run, in)
	defer stopDaemon(t, cancel, errc)

	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()

	started := rpc(t, conn, 1, "discover", nil)
	if !strings.Contains(string(started), `"started":true`) {
		t.Fatalf("discover %s", started)
	}
	_ = waitNote(t, conn, "discoverDone")
	started = rpc(t, conn, 2, "addClusters", map[string]any{"ids": []string{"azure-cli|sub-a:rg-prod:aks-prod"}})
	if !strings.Contains(string(started), `"started":true`) {
		t.Fatalf("addClusters %s", started)
	}
	added := waitNote(t, conn, "addDone")
	var addRes struct {
		Added []struct {
			Name string `json:"name"`
			Host string `json:"host"`
		} `json:"added"`
	}
	if err := json.Unmarshal(added, &addRes); err != nil {
		t.Fatal(err)
	}
	if len(addRes.Added) != 1 || addRes.Added[0].Name != "aks-prod" || addRes.Added[0].Host != "aks.example" {
		t.Fatalf("added %+v", addRes)
	}
	// The kubeconfig came from the provider, for the id it listed.
	in.mu.Lock()
	asked := strings.Join(in.calls, "\n")
	in.mu.Unlock()
	if !strings.Contains(asked, `azure-cli v1/kubeconfig {"id":"sub-a:rg-prod:aks-prod"}`) {
		t.Fatalf("provider calls:\n%s", asked)
	}

	info, err := os.Stat(filepath.Join(cfg.StateDir, "kube", "aks-prod.kubeconfig"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	body, _ := os.ReadFile(filepath.Join(cfg.StateDir, "kube", "aks-prod.kubeconfig"))
	if !strings.Contains(string(body), "secret-token") {
		t.Fatal("credentials were not stored")
	}

	list := rpc(t, conn, 3, "listClusters", nil)
	if strings.Contains(string(list), "secret-token") {
		t.Fatalf("list leaked token: %s", list)
	}

	started = rpc(t, conn, 4, "importKubeconfig", map[string]any{
		"contentBase64": encodeExport(sampleKubeconfig("https://other.example:6443", "imported-token", "")),
		"name":          "from-file",
	})
	if !strings.Contains(string(started), `"started":true`) {
		t.Fatalf("import start %s", started)
	}
	imp := waitNote(t, conn, "importDone")
	if !strings.Contains(string(imp), "from-file") {
		t.Fatalf("import %s", imp)
	}

	rpc(t, conn, 5, "removeClusters", map[string]any{"names": []string{"from-file"}})
	list = rpc(t, conn, 6, "listClusters", nil)
	if strings.Contains(string(list), "from-file") {
		t.Fatalf("still there %s", list)
	}

	exp := rpc(t, conn, 7, "exportConfig", map[string]any{
		"vault":   "prod",
		"address": "https://127.0.0.1:41020",
		"ca":      "/tmp/ca.pem",
		"cert":    "/tmp/c.pem",
		"key":     "/tmp/k.pem",
	})
	if strings.Contains(string(exp), "secret-token") {
		t.Fatalf("export leaked token: %s", exp)
	}
	if !strings.Contains(string(exp), "prod/aks-prod") || !strings.Contains(string(exp), "https://127.0.0.1:41020/aks-prod") {
		t.Fatalf("export %s", exp)
	}
}

func TestProxyForwardsAnd401(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer good-token" {
			http.Error(w, `{"kind":"Status","reason":"Unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if strings.Contains(r.URL.RawQuery, "watch=true") {
			w.Header().Set("Content-Type", "application/json")
			flusher, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, `{"type":"ADDED","object":{"metadata":{"name":"lab"}}}`+"\n")
			if flusher != nil {
				flusher.Flush()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"kind":"NamespaceList","items":[{"metadata":{"name":"default"}}]}`)
	}))
	defer upstream.Close()

	ca := pemCert(t, upstream)
	kube := sampleKubeconfig(upstream.URL, "good-token", ca)
	run := &fakeRunner{bins: map[string]bool{"kubectl": true}}
	cfg, cancel, errc := startDaemon(t, "prod", run)
	defer stopDaemon(t, cancel, errc)

	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	rpc(t, conn, 1, "importKubeconfig", map[string]any{
		"contentBase64": encodeExport(kube),
		"name":          "aks-prod",
	})
	_ = waitNote(t, conn, "importDone")
	approveUnchecked(t, conn)

	client := unixHTTPClient(cfg.KubeSocket)
	resp, err := client.Get("http://kubed/aks-prod/api/v1/namespaces")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "default") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}

	req, _ := http.NewRequest(http.MethodGet, "http://kubed/aks-prod/api/v1/namespaces?watch=true", nil)
	req.Header.Set("Authorization", "Bearer forged")
	req.Header.Set("Impersonate-User", "evil")
	wresp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	wbody, _ := io.ReadAll(wresp.Body)
	wresp.Body.Close()
	if wresp.StatusCode != 200 || !strings.Contains(string(wbody), "ADDED") {
		t.Fatalf("watch %d %s", wresp.StatusCode, wbody)
	}

	bad := sampleKubeconfig(upstream.URL, "wrong-token", ca)
	rpc(t, conn, 2, "removeClusters", map[string]any{"names": []string{"aks-prod"}})
	rpc(t, conn, 3, "importKubeconfig", map[string]any{
		"contentBase64": encodeExport(bad),
		"name":          "aks-prod",
	})
	_ = waitNote(t, conn, "importDone")
	approveUnchecked(t, conn)
	resp, err = client.Get("http://kubed/aks-prod/api/v1/namespaces")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token status %d body %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "Unauthorized") {
		t.Fatalf("401 body %s", body)
	}
}

func TestWatchClosedMidStream(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer good-token" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijack")
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n")
		_, _ = buf.WriteString(`{"type":"ADDED"}` + "\n")
		_ = buf.Flush()
		_ = conn.Close()
	}))
	defer upstream.Close()
	ca := pemCert(t, upstream)
	kube := sampleKubeconfig(upstream.URL, "good-token", ca)
	cfg, cancel, errc := startDaemon(t, "prod", &fakeRunner{bins: map[string]bool{"kubectl": true}})
	defer stopDaemon(t, cancel, errc)
	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	rpc(t, conn, 1, "importKubeconfig", map[string]any{
		"contentBase64": encodeExport(kube),
		"name":          "aks-prod",
	})
	_ = waitNote(t, conn, "importDone")
	approveUnchecked(t, conn)

	client := unixHTTPClient(cfg.KubeSocket)
	resp, err := client.Get("http://kubed/aks-prod/api/v1/pods?watch=true")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "ADDED") {
		t.Fatalf("body %s", body)
	}
}

func TestMergeExports(t *testing.T) {
	t.Parallel()
	prod := renderExport(exportParams{Vault: "prod", Address: "https://127.0.0.1:1", CA: "ca", Cert: "c", Key: "k"}, []clusterMeta{{Name: "aks-prod"}})
	dev := renderExport(exportParams{Vault: "dev", Address: "https://127.0.0.1:2", CA: "ca", Cert: "c", Key: "k"}, []clusterMeta{{Name: "doks-lab"}})
	got := string(mergeExports(map[string][]byte{"prod": []byte(prod), "dev": []byte(dev)}))
	if !strings.Contains(got, "prod/aks-prod") || !strings.Contains(got, "dev/doks-lab") {
		t.Fatalf("merged %s", got)
	}
}

func TestSIGTERMExits(t *testing.T) {
	bin := buildKubed(t)
	dir := t.TempDir()
	control := filepath.Join(dir, "c.sock")
	kube := filepath.Join(dir, "k.sock")
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"CV_VAULT=prod",
		"CV_CONTROL_SOCKET="+control,
		"CV_CHANNEL_KUBECTL_SOCKET="+kube,
		"CV_DATA_DIR="+filepath.Join(dir, "state"),
	)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitFile(t, control)
	waitFile(t, kube)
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
		t.Fatal("kubed did not exit after SIGTERM")
	}
}

type fakeRunner struct {
	mu    sync.Mutex
	bins  map[string]bool
	files map[string][]byte
	calls []string
}

func (f *fakeRunner) Look(name string) (string, error) {
	if f.bins[name] {
		return "/fake/" + name, nil
	}
	return "", fmt.Errorf("%s is not installed", name)
}

func (f *fakeRunner) Run(ctx context.Context, name string, args, env []string, stdin []byte) ([]byte, []byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	f.mu.Unlock()
	if !f.bins[name] {
		return nil, nil, fmt.Errorf("%s is not installed", name)
	}
	joined := strings.Join(args, " ")
	switch name {
	case "kubectl":
		return []byte(`{"clientVersion":{"gitVersion":"v1.39.2"}}`), nil, nil
	case "kubelogin":
		tok := "exec-token"
		if f.files != nil && len(f.files["exec-token"]) > 0 {
			tok = string(f.files["exec-token"])
		}
		exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		if f.files != nil && len(f.files["exec-exp"]) > 0 {
			exp = string(f.files["exec-exp"])
		}
		return []byte(fmt.Sprintf(`{"kind":"ExecCredential","status":{"token":%q,"expirationTimestamp":%q}}`, tok, exp)), nil, nil
	case "az":
		if strings.Contains(joined, "account list") {
			return []byte(`[{"id":"sub-a","name":"Subscription A"},{"id":"sub-b","name":"Subscription B"}]`), nil, nil
		}
		if strings.Contains(joined, "aks list") && strings.Contains(joined, "sub-a") {
			return []byte(`[{"name":"aks-prod","location":"eastus","resourceGroup":"rg-prod","kubernetesVersion":"1.29.7","id":"/subscriptions/sub-a/resourceGroups/rg-prod/providers/Microsoft.ContainerService/managedClusters/aks-prod"}]`), nil, nil
		}
		if strings.Contains(joined, "aks list") && strings.Contains(joined, "sub-b") {
			return []byte(`[{"name":"aks-staging","location":"eastus","resourceGroup":"rg-staging","kubernetesVersion":"1.39.0","id":"/subscriptions/sub-b/resourceGroups/rg-staging/providers/Microsoft.ContainerService/managedClusters/aks-staging"}]`), nil, nil
		}
		if strings.Contains(joined, "get-credentials") {
			path := flagValue(args, "--file")
			body := f.files["kube"]
			if err := os.WriteFile(path, body, 0o600); err != nil {
				return nil, nil, err
			}
			return []byte("ok"), nil, nil
		}
	case "doctl":
		if strings.Contains(joined, "cluster list") {
			return []byte(`[{"id":"doks-lab","name":"doks-lab","region":"nyc1","version":"1.30.2"}]`), nil, nil
		}
		if strings.Contains(joined, "kubeconfig save") {
			path := envValue(env, "KUBECONFIG")
			if err := os.WriteFile(path, f.files["kube"], 0o600); err != nil {
				return nil, nil, err
			}
			return []byte("ok"), nil, nil
		}
	case "linode-cli":
		if strings.Contains(joined, "clusters-list") {
			return []byte(`[{"id":101,"label":"lke-dev","region":"us-east","k8s_version":"1.29.4"}]`), nil, nil
		}
		if strings.Contains(joined, "kubeconfig-view") {
			quoted, err := json.Marshal(string(f.files["kube"]))
			if err != nil {
				return nil, nil, err
			}
			return []byte(`[{"kubeconfig":` + string(quoted) + `}]`), nil, nil
		}
	}
	return nil, []byte("unexpected " + name + " " + joined), fmt.Errorf("unexpected %s %s", name, joined)
}

func azureDOLinodeRunner(t *testing.T, kube string) *fakeRunner {
	t.Helper()
	if kube == "" {
		kube = sampleKubeconfig("https://aks.example:443", "tok", "")
	}
	return &fakeRunner{
		bins:  map[string]bool{"kubectl": true, "az": true, "doctl": true, "linode-cli": true},
		files: map[string][]byte{"kube": []byte(kube)},
	}
}

func sampleKubeconfig(server, token, caPEM string) string {
	extra := ""
	if caPEM != "" {
		extra = "    certificate-authority-data: " + encodeExport(caPEM) + "\n    insecure-skip-tls-verify: true\n"
	}
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: %s
%susers:
- name: c
  user:
    token: %s
contexts:
- name: c
  context:
    cluster: c
    user: c
current-context: c
`, server, extra, token)
}

func pemCert(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	cert := srv.Certificate()
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}

func startDaemon(t *testing.T, vault string, run Runner) (config, context.CancelFunc, <-chan error) {
	t.Helper()
	return startDaemonWith(t, vault, run, &fakeIntegrations{})
}

func startDaemonWith(t *testing.T, vault string, run Runner, in integrator) (config, context.CancelFunc, <-chan error) {
	t.Helper()
	dir := t.TempDir()
	cfg := config{
		Vault:         vault,
		ControlSocket: filepath.Join(dir, "c.sock"),
		KubeSocket:    filepath.Join(dir, "k.sock"),
		DataDir:       filepath.Join(dir, "state"),
		StateDir:      filepath.Join(dir, "state"),
		Now:           time.Now,
		Runner:        run,
		Integrations:  in,
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg) }()
	waitFile(t, cfg.ControlSocket)
	waitFile(t, cfg.KubeSocket)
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

// approveUnchecked does what the tab does once the person has approved
// the addresses of new clusters in a prompt that said which of them have
// the check of the server's certificate turned off.
func approveUnchecked(t *testing.T, conn net.Conn) {
	t.Helper()
	var list struct {
		Clusters []clusterMeta `json:"clusters"`
	}
	if err := json.Unmarshal(rpc(t, conn, 900, "listClusters", nil), &list); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range list.Clusters {
		if c.CertUnconfirmed {
			names = append(names, c.Name)
		}
	}
	if len(names) > 0 {
		rpc(t, conn, 901, "confirmClusters", map[string]any{"names": names})
	}
}

func rpc(t *testing.T, conn net.Conn, id int, method string, params any) json.RawMessage {
	t.Helper()
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	b, _ := json.Marshal(req)
	if _, err := conn.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
	return readRPC(t, conn, method)
}

func readRPC(t *testing.T, conn net.Conn, method string) json.RawMessage {
	t.Helper()
	line := readLine(t, conn)
	_ = method
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
		Method string          `json:"method"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("reply %s: %v", line, err)
	}
	if resp.Error != nil {
		t.Fatalf("%s error %+v", method, resp.Error)
	}
	return resp.Result
}

func waitNote(t *testing.T, conn net.Conn, method string) json.RawMessage {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		line := readLine(t, conn)
		var note struct {
			Method string `json:"method"`
			Params struct {
				Error  string          `json:"error"`
				Result json.RawMessage `json:"result"`
			} `json:"params"`
		}
		if err := json.Unmarshal(line, &note); err != nil {
			t.Fatalf("note %s: %v", line, err)
		}
		if note.Method != method {
			continue
		}
		if note.Params.Error != "" {
			t.Fatalf("%s: %s", method, note.Params.Error)
		}
		if len(note.Params.Result) == 0 {
			return json.RawMessage(`{}`)
		}
		return note.Params.Result
	}
	t.Fatalf("timed out waiting for %s", method)
	return nil
}

func readLine(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var buf []byte
	tmp := make([]byte, 1)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[0])
			if tmp[0] == '\n' {
				return buf
			}
		}
		if err != nil {
			t.Fatalf("read: %v", err)
		}
	}
}

func unixHTTPClient(socket string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

func buildKubed(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "kubed")
	cmd := exec.Command("go", "build", "-trimpath", "-o", bin, ".")
	cmd.Dir = "."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build kubed: %v\n%s", err, out)
	}
	return bin
}

func flagValue(args []string, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func envValue(env []string, key string) string {
	prefix := key + "="
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			return strings.TrimPrefix(e, prefix)
		}
	}
	return ""
}
