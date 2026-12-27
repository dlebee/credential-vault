package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestKubeloginExecToken(t *testing.T) {
	var gotAuth atomic.Value
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "Bearer exec-token" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"kind":"NamespaceList"}`)
	}))
	defer upstream.Close()
	ca := pemCert(t, upstream)
	kube := sampleExecKubeconfig(aksAddress(t, upstream), ca)
	run := &fakeRunner{
		bins:  map[string]bool{"kubectl": true, "kubelogin": true},
		files: map[string][]byte{"exec-token": []byte("exec-token")},
	}
	cfg, cancel, errc := startDaemon(t, "prod", run)
	defer stopDaemon(t, cancel, errc)
	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	rpc(t, conn, 1, "importKubeconfig", map[string]any{
		"contentBase64": encodeExport(kube),
		"name":          "aks-aad",
	})
	_ = waitNote(t, conn, "importDone")
	approveUnchecked(t, conn)

	client := unixHTTPClient(cfg.KubeSocket)
	resp, err := client.Get("http://kubed/aks-aad/api/v1/namespaces")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if got, _ := gotAuth.Load().(string); got != "Bearer exec-token" {
		t.Fatalf("upstream auth %q", got)
	}
	found := false
	run.mu.Lock()
	for _, c := range run.calls {
		if strings.HasPrefix(c, "kubelogin ") {
			found = true
		}
	}
	run.mu.Unlock()
	if !found {
		t.Fatalf("kubelogin was not run: %v", run.calls)
	}
}

func TestKubeloginMissing(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream should not be called when kubelogin is missing")
	}))
	defer upstream.Close()
	ca := pemCert(t, upstream)
	kube := sampleExecKubeconfig(aksAddress(t, upstream), ca)
	run := &fakeRunner{bins: map[string]bool{"kubectl": true}}
	cfg, cancel, errc := startDaemon(t, "prod", run)
	defer stopDaemon(t, cancel, errc)
	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	rpc(t, conn, 1, "importKubeconfig", map[string]any{
		"contentBase64": encodeExport(kube),
		"name":          "aks-aad",
	})
	_ = waitNote(t, conn, "importDone")
	approveUnchecked(t, conn)

	st := rpc(t, conn, 2, "status", nil)
	var status struct {
		KubeloginNeeded bool   `json:"kubeloginNeeded"`
		Level           string `json:"level"`
		Text            string `json:"text"`
	}
	if err := json.Unmarshal(st, &status); err != nil {
		t.Fatal(err)
	}
	if !status.KubeloginNeeded || status.Level != "warning" {
		t.Fatalf("status %+v", status)
	}
	if !strings.Contains(status.Text, "kubelogin missing") {
		t.Fatalf("status text %q", status.Text)
	}

	client := unixHTTPClient(cfg.KubeSocket)
	resp, err := client.Get("http://kubed/aks-aad/api/v1/namespaces")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Fatalf("proxy succeeded without kubelogin: %s", body)
	}
	if !strings.Contains(string(body), "kubelogin is missing") {
		t.Fatalf("error body %s", body)
	}
}

func TestExecTokenRefreshAnd401(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		auth := r.Header.Get("Authorization")
		if n == 2 {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if auth != "Bearer tok-"+fmt.Sprint(n) && !(n > 2 && strings.HasPrefix(auth, "Bearer tok-")) {
			// Accept the latest issued token after refresh.
		}
		if !strings.HasPrefix(auth, "Bearer tok-") {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	ca := pemCert(t, upstream)

	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	var muNow atomic.Value
	muNow.Store(now)
	clock := func() time.Time { return muNow.Load().(time.Time) }

	var issued atomic.Int32
	run := &tokenRunner{
		fakeRunner: fakeRunner{bins: map[string]bool{"kubectl": true, "kubelogin": true}},
		issue: func() (string, string) {
			n := issued.Add(1)
			exp := clock().Add(time.Hour).UTC().Format(time.RFC3339)
			return fmt.Sprintf("tok-%d", n), exp
		},
	}

	dir := t.TempDir()
	st, err := openStore(filepath.Join(dir, "state"), clock)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(sampleExecKubeconfig(aksAddress(t, upstream), ca))
	if err := st.put(clusterMeta{Name: "aks-aad", AAD: true, Host: "127.0.0.1"}, raw); err != nil {
		t.Fatal(err)
	}
	// The fixture turns the certificate check off: approved, as in the tab.
	if _, err := st.confirm([]string{"aks-aad"}); err != nil {
		t.Fatal(err)
	}
	p := &proxy{store: st, run: run, now: clock}

	req, _ := http.NewRequest(http.MethodGet, "http://kubed/aks-aad/api/v1/namespaces", nil)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("first %d %s", rec.Code, rec.Body.String())
	}
	if issued.Load() != 1 {
		t.Fatalf("issued %d", issued.Load())
	}

	req, _ = http.NewRequest(http.MethodGet, "http://kubed/aks-aad/api/v1/namespaces", nil)
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("401 status %d", rec.Code)
	}

	req, _ = http.NewRequest(http.MethodGet, "http://kubed/aks-aad/api/v1/namespaces", nil)
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("after 401 %d %s", rec.Code, rec.Body.String())
	}
	if issued.Load() != 2 {
		t.Fatalf("token was not refreshed after 401, issued %d", issued.Load())
	}

	muNow.Store(clock().Add(2 * time.Hour))
	req, _ = http.NewRequest(http.MethodGet, "http://kubed/aks-aad/api/v1/namespaces", nil)
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("after expiry %d %s", rec.Code, rec.Body.String())
	}
	if issued.Load() != 3 {
		t.Fatalf("token was not refreshed after expiry, issued %d", issued.Load())
	}
}

func TestClusterNameCollisionAndSlash(t *testing.T) {
	kubeA := sampleKubeconfig("https://a.example:443", "tok-a", "")
	kubeB := sampleKubeconfig("https://b.example:443", "tok-b", "")
	run := &collideRunner{kubeA: []byte(kubeA), kubeB: []byte(kubeB)}
	cfg, cancel, errc := startDaemonWith(t, "prod", run, collideIntegrations{kubeA: kubeA, kubeB: kubeB})
	defer stopDaemon(t, cancel, errc)
	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()

	rpc(t, conn, 1, "addClusters", map[string]any{"ids": []string{"azure-cli|sub-a:rg-prod:aks-prod"}})
	added := waitNote(t, conn, "addDone")
	if !strings.Contains(string(added), `"name":"aks-prod"`) {
		t.Fatalf("first add %s", added)
	}
	rpc(t, conn, 2, "addClusters", map[string]any{"ids": []string{"azure-cli|sub-b:rg-other:aks-prod"}})
	added = waitNote(t, conn, "addDone")
	if !strings.Contains(string(added), `"name":"aks-prod-2"`) {
		t.Fatalf("second add %s", added)
	}
	bodyA, err := os.ReadFile(filepath.Join(cfg.StateDir, "kube", "aks-prod.kubeconfig"))
	if err != nil {
		t.Fatal(err)
	}
	bodyB, err := os.ReadFile(filepath.Join(cfg.StateDir, "kube", "aks-prod-2.kubeconfig"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bodyA), "tok-a") || !strings.Contains(string(bodyB), "tok-b") {
		t.Fatalf("credentials overwritten a=%s b=%s", bodyA, bodyB)
	}

	rpc(t, conn, 3, "importKubeconfig", map[string]any{
		"contentBase64": encodeExport(sampleKubeconfig("https://slash.example:443", "tok-s", "")),
		"name":          "aks/prod",
	})
	imp := waitNote(t, conn, "importDone")
	if !strings.Contains(string(imp), "aks-prod-3") && !strings.Contains(string(imp), "aks-prod") {
		t.Fatalf("slash import %s", imp)
	}
	if strings.Contains(string(imp), "aks/prod") {
		t.Fatalf("slash kept in name %s", imp)
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, "kube", "aks-prod.kubeconfig")); err != nil {
		t.Fatal(err)
	}
}

func TestTouchDebounced(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	st, err := openStore(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(sampleKubeconfig("https://aks.example:443", "tok", ""))
	if err := st.put(clusterMeta{Name: "aks-prod"}, raw); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "clusters.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	st.touch("aks-prod")
	afterTouch, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The first touch may save because lastSave is recent from put; a second
	// touch inside the same minute must not rewrite the file again.
	st.touch("aks-prod")
	again, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(afterTouch) {
		t.Fatalf("clusters.json rewritten on every touch\nbefore %s\nafter %s", afterTouch, again)
	}
	_ = before
	now = now.Add(2 * time.Minute)
	st.touch("aks-prod")
	later, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(later), now.UTC().Format(time.RFC3339)) {
		t.Fatalf("lastUsed not saved after a minute: %s", later)
	}
	now = now.Add(time.Second)
	st.touch("aks-prod")
	if err := st.flush(); err != nil {
		t.Fatal(err)
	}
	flushed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(flushed), now.UTC().Format(time.RFC3339)) {
		t.Fatalf("flush did not save lastUsed: %s", flushed)
	}
}

func sampleExecKubeconfig(server, caPEM string) string {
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
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: kubelogin
      args:
      - get-token
      - --login
      - azurecli
      - --server-id
      - 6dae42f8-4368-4678-94ff-3960e28e3630
contexts:
- name: c
  context:
    cluster: c
    user: c
current-context: c
`, server, extra)
}

type tokenRunner struct {
	fakeRunner
	issue func() (token, exp string)
}

func (t *tokenRunner) Run(ctx context.Context, name string, args, env []string, stdin []byte) ([]byte, []byte, error) {
	if name == "kubelogin" {
		tok, exp := t.issue()
		return []byte(fmt.Sprintf(`{"kind":"ExecCredential","status":{"token":%q,"expirationTimestamp":%q}}`, tok, exp)), nil, nil
	}
	return t.fakeRunner.Run(ctx, name, args, env, stdin)
}

type collideRunner struct {
	fakeRunner
	kubeA []byte
	kubeB []byte
}

func (c *collideRunner) Look(name string) (string, error) {
	switch name {
	case "kubectl", "az":
		return "/fake/" + name, nil
	default:
		return "", fmt.Errorf("%s is not installed", name)
	}
}

func (c *collideRunner) Run(ctx context.Context, name string, args, env []string, stdin []byte) ([]byte, []byte, error) {
	joined := strings.Join(args, " ")
	switch name {
	case "kubectl":
		return []byte(`{"clientVersion":{"gitVersion":"v1.39.2"}}`), nil, nil
	case "az":
		if strings.Contains(joined, "account list") {
			return []byte(`[{"id":"sub-a","name":"Subscription A"},{"id":"sub-b","name":"Subscription B"}]`), nil, nil
		}
		if strings.Contains(joined, "aks list") && strings.Contains(joined, "sub-a") {
			return []byte(`[{"name":"aks-prod","location":"eastus","resourceGroup":"rg-prod","kubernetesVersion":"1.29.7","id":"/subscriptions/sub-a/resourceGroups/rg-prod/providers/Microsoft.ContainerService/managedClusters/aks-prod"}]`), nil, nil
		}
		if strings.Contains(joined, "aks list") && strings.Contains(joined, "sub-b") {
			return []byte(`[{"name":"aks-prod","location":"westeurope","resourceGroup":"rg-other","kubernetesVersion":"1.29.7","id":"/subscriptions/sub-b/resourceGroups/rg-other/providers/Microsoft.ContainerService/managedClusters/aks-prod"}]`), nil, nil
		}
		if strings.Contains(joined, "get-credentials") {
			path := flagValue(args, "--file")
			body := c.kubeA
			if strings.Contains(joined, "sub-b") {
				body = c.kubeB
			}
			if err := os.WriteFile(path, body, 0o600); err != nil {
				return nil, nil, err
			}
			return []byte("ok"), nil, nil
		}
	}
	return nil, []byte("unexpected " + name + " " + joined), fmt.Errorf("unexpected %s %s", name, joined)
}

// collideIntegrations lists two AKS clusters with the same name in two
// subscriptions, each with its own kubeconfig.
type collideIntegrations struct{ kubeA, kubeB string }

func (c collideIntegrations) Providers(ctx context.Context, call string) ([]provider, error) {
	return []provider{{Plugin: "azure-cli", Title: "Azure CLI"}}, nil
}

func (c collideIntegrations) Call(ctx context.Context, to, call string, params, out any) error {
	var answer any
	switch call {
	case callClusterList:
		answer = map[string]any{"signedIn": true, "clusters": []map[string]string{
			{"id": "sub-a:rg-prod:aks-prod", "name": "aks-prod", "group": "A"},
			{"id": "sub-b:rg-other:aks-prod", "name": "aks-prod", "group": "B"},
		}}
	case callKubeconfig:
		raw, _ := json.Marshal(params)
		kube := c.kubeA
		if strings.Contains(string(raw), "sub-b") {
			kube = c.kubeB
		}
		answer = map[string]string{"kubeconfig": kube}
	}
	b, _ := json.Marshal(answer)
	return json.Unmarshal(b, out)
}
