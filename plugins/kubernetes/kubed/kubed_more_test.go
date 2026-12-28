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

// A cluster that signs in with a command gets its token from the provider
// plugin, through the daemon as it runs in the vault.
func TestSignInTokenFromTheProvider(t *testing.T) {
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
	kube := sampleExecKubeconfig(clusterAddress(t, upstream), ca)
	prov := &fakeProvider{Token: "exec-token"}
	run := &fakeRunner{bins: map[string]bool{"kubectl": true}}
	cfg, cancel, errc := startDaemonWith(t, "prod", run, prov)
	defer stopDaemon(t, cancel, errc)
	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	rpc(t, conn, 1, "importKubeconfig", map[string]any{
		"contentBase64": encodeExport(kube),
		"name":          "lab-exec",
	})
	_ = waitNote(t, conn, "importDone")
	approveUnchecked(t, conn)

	client := unixHTTPClient(cfg.KubeSocket)
	resp, err := client.Get("http://kubed/lab-exec/api/v1/namespaces")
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
	if ran := prov.ran(); len(ran) != 1 || ran[0] != "cloud-login get-token --cluster lab" {
		t.Fatalf("the provider was asked %q", ran)
	}
	// kubed itself ran kubectl for its version at most, never a sign-in.
	run.mu.Lock()
	defer run.mu.Unlock()
	for _, c := range run.calls {
		if !strings.HasPrefix(c, "kubectl ") {
			t.Fatalf("kubed ran %q", c)
		}
	}
}

// A provider that cannot sign in right now: the cluster is still stored,
// the status says why in the provider's words, and a request is answered
// with them without reaching the cluster.
func TestSignInProblemOfTheProvider(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream should not be called when the provider cannot sign in")
	}))
	defer upstream.Close()
	ca := pemCert(t, upstream)
	kube := sampleExecKubeconfig(clusterAddress(t, upstream), ca)
	run := &fakeRunner{bins: map[string]bool{"kubectl": true}}
	prov := &fakeProvider{Problem: "cloud-login is missing: add it from the Cloud CLI tab"}
	cfg, cancel, errc := startDaemonWith(t, "prod", run, prov)
	defer stopDaemon(t, cancel, errc)
	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()
	rpc(t, conn, 1, "importKubeconfig", map[string]any{
		"contentBase64": encodeExport(kube),
		"name":          "lab-exec",
	})
	_ = waitNote(t, conn, "importDone")
	approveUnchecked(t, conn)

	st := rpc(t, conn, 2, "status", nil)
	var status struct {
		Problems []signInProblem `json:"signInProblems"`
		Level    string          `json:"level"`
		Text     string          `json:"text"`
	}
	if err := json.Unmarshal(st, &status); err != nil {
		t.Fatal(err)
	}
	if len(status.Problems) != 1 || status.Problems[0].Cluster != "lab-exec" || status.Level != "warning" {
		t.Fatalf("status %+v", status)
	}
	if status.Text != "kubectl 1.39.2 · 1 clusters in prod · lab-exec: cloud-login is missing: add it from the Cloud CLI tab" {
		t.Fatalf("status text %q", status.Text)
	}

	client := unixHTTPClient(cfg.KubeSocket)
	resp, err := client.Get("http://kubed/lab-exec/api/v1/namespaces")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "cloud-login is missing") {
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
	run := &clockProvider{issue: func() (string, string) {
		n := issued.Add(1)
		exp := clock().Add(time.Hour).UTC().Format(time.RFC3339)
		return fmt.Sprintf("tok-%d", n), exp
	}}

	dir := t.TempDir()
	st, err := openStore(filepath.Join(dir, "state"), clock)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(sampleExecKubeconfig(clusterAddress(t, upstream), ca))
	if err := st.put(clusterMeta{Name: "lab-exec", SignIn: "cloud-cli", Host: "127.0.0.1"}, raw); err != nil {
		t.Fatal(err)
	}
	// The fixture turns the certificate check off: approved, as in the tab.
	if _, err := st.confirm([]string{"lab-exec"}); err != nil {
		t.Fatal(err)
	}
	p := &proxy{store: st, signIns: &signIns{integ: run}, now: clock}

	req, _ := http.NewRequest(http.MethodGet, "http://kubed/lab-exec/api/v1/namespaces", nil)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("first %d %s", rec.Code, rec.Body.String())
	}
	if issued.Load() != 1 {
		t.Fatalf("issued %d", issued.Load())
	}

	req, _ = http.NewRequest(http.MethodGet, "http://kubed/lab-exec/api/v1/namespaces", nil)
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("401 status %d", rec.Code)
	}

	req, _ = http.NewRequest(http.MethodGet, "http://kubed/lab-exec/api/v1/namespaces", nil)
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("after 401 %d %s", rec.Code, rec.Body.String())
	}
	if issued.Load() != 2 {
		t.Fatalf("token was not refreshed after 401, issued %d", issued.Load())
	}

	muNow.Store(clock().Add(2 * time.Hour))
	req, _ = http.NewRequest(http.MethodGet, "http://kubed/lab-exec/api/v1/namespaces", nil)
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
	run := &fakeRunner{bins: map[string]bool{"kubectl": true}}
	cfg, cancel, errc := startDaemonWith(t, "prod", run, collideIntegrations{kubeA: kubeA, kubeB: kubeB})
	defer stopDaemon(t, cancel, errc)
	conn := dialUnix(t, cfg.ControlSocket)
	defer conn.Close()

	rpc(t, conn, 1, "addClusters", map[string]any{"ids": []string{"cloud-cli|sub-a:rg-prod:cloud-prod"}})
	added := waitNote(t, conn, "addDone")
	if !strings.Contains(string(added), `"name":"cloud-prod"`) {
		t.Fatalf("first add %s", added)
	}
	rpc(t, conn, 2, "addClusters", map[string]any{"ids": []string{"cloud-cli|sub-b:rg-other:cloud-prod"}})
	added = waitNote(t, conn, "addDone")
	if !strings.Contains(string(added), `"name":"cloud-prod-2"`) {
		t.Fatalf("second add %s", added)
	}
	bodyA, err := os.ReadFile(filepath.Join(cfg.StateDir, "kube", "cloud-prod.kubeconfig"))
	if err != nil {
		t.Fatal(err)
	}
	bodyB, err := os.ReadFile(filepath.Join(cfg.StateDir, "kube", "cloud-prod-2.kubeconfig"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bodyA), "tok-a") || !strings.Contains(string(bodyB), "tok-b") {
		t.Fatalf("credentials overwritten a=%s b=%s", bodyA, bodyB)
	}

	rpc(t, conn, 3, "importKubeconfig", map[string]any{
		"contentBase64": encodeExport(sampleKubeconfig("https://slash.example:443", "tok-s", "")),
		"name":          "cloud/prod",
	})
	imp := waitNote(t, conn, "importDone")
	if !strings.Contains(string(imp), "cloud-prod-3") && !strings.Contains(string(imp), "cloud-prod") {
		t.Fatalf("slash import %s", imp)
	}
	if strings.Contains(string(imp), "cloud/prod") {
		t.Fatalf("slash kept in name %s", imp)
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, "kube", "cloud-prod.kubeconfig")); err != nil {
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
	raw := []byte(sampleKubeconfig("https://prod.example:443", "tok", ""))
	if err := st.put(clusterMeta{Name: "cloud-prod"}, raw); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "clusters.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	st.touch("cloud-prod")
	afterTouch, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The first touch may save because lastSave is recent from put; a second
	// touch inside the same minute must not rewrite the file again.
	st.touch("cloud-prod")
	again, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(afterTouch) {
		t.Fatalf("clusters.json rewritten on every touch\nbefore %s\nafter %s", afterTouch, again)
	}
	_ = before
	now = now.Add(2 * time.Minute)
	st.touch("cloud-prod")
	later, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(later), now.UTC().Format(time.RFC3339)) {
		t.Fatalf("lastUsed not saved after a minute: %s", later)
	}
	now = now.Add(time.Second)
	st.touch("cloud-prod")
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
      command: cloud-login
      args:
      - get-token
      - --cluster
      - lab
contexts:
- name: c
  context:
    cluster: c
    user: c
current-context: c
`, server, extra)
}

// clockProvider is a provider plugin whose tokens end by the test's clock.
type clockProvider struct {
	fakeProvider
	issue func() (token, exp string)
}

func (c *clockProvider) Call(_ context.Context, _, _ string, _, out any) error {
	tok, exp := c.issue()
	b, _ := json.Marshal(credentialAnswer{Mine: true, Token: tok, ExpiresAt: exp})
	return json.Unmarshal(b, out)
}

// collideIntegrations lists two clusters with the same name in two
// accounts, each with its own kubeconfig.
type collideIntegrations struct{ kubeA, kubeB string }

func (c collideIntegrations) Providers(ctx context.Context, call string) ([]provider, error) {
	return []provider{{Plugin: "cloud-cli", Title: "Cloud CLI"}}, nil
}

func (c collideIntegrations) Call(ctx context.Context, to, call string, params, out any) error {
	var answer any
	switch call {
	case callClusterList:
		answer = map[string]any{"signedIn": true, "clusters": []map[string]string{
			{"id": "sub-a:rg-prod:cloud-prod", "name": "cloud-prod", "group": "A"},
			{"id": "sub-b:rg-other:cloud-prod", "name": "cloud-prod", "group": "B"},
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
