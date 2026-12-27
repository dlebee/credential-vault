package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// seenRequests records what an upstream API server was sent.
type seenRequests struct {
	mu   sync.Mutex
	auth []string
}

func (s *seenRequests) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.auth = append(s.auth, r.Header.Get("Authorization"))
		s.mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (s *seenRequests) all() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.auth, ",")
}

// recordRunner is a vault where every tool exists; it records each run.
type recordRunner struct {
	mu   sync.Mutex
	runs []string
	envs [][]string
}

func (r *recordRunner) Look(name string) (string, error) { return "/tools/" + name, nil }
func (r *recordRunner) Run(_ context.Context, name string, args, env []string, _ []byte) ([]byte, []byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.runs = append(r.runs, name+" "+strings.Join(args, " "))
	r.envs = append(r.envs, env)
	return []byte(`{"status":{"token":"run-token"}}`), nil, nil
}

func (r *recordRunner) ran() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.runs...)
}

func importDaemon(t *testing.T, run Runner) (*daemon, *httptest.Server) {
	t.Helper()
	st, err := openStore(t.TempDir(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	d := &daemon{cfg: config{Vault: "v"}, store: st, run: run, proxy: &proxy{store: st, run: run, now: time.Now}}
	front := httptest.NewServer(d.proxy)
	t.Cleanup(front.Close)
	return d, front
}

func importFile(d *daemon, name, kube string) error {
	_, err := d.importKubeconfig(base64.StdEncoding.EncodeToString([]byte(kube)), name)
	return err
}

func getStatus(t *testing.T, url string) string {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return fmt.Sprintf("%d %s", resp.StatusCode, b)
}

func twoContextKubeconfig(prodURL, prodCA, devURL string) string {
	return `apiVersion: v1
kind: Config
clusters:
- name: prod
  cluster:
    certificate-authority-data: ` + prodCA + `
    insecure-skip-tls-verify: true
    server: ` + prodURL + `
- name: dev
  cluster:
    insecure-skip-tls-verify: true
    server: ` + devURL + `
contexts:
- name: prod
  context:
    cluster: prod
    user: prod
- name: dev
  context:
    cluster: dev
    user: dev
current-context: prod
users:
- name: prod
  user:
    token: PROD-TOKEN
- name: dev
  user:
    client-certificate-data: Y2VydA==
    client-key-data: a2V5
`
}

// A file with several contexts becomes one cluster per context, each with
// its own server and its own user: a token never reaches another
// context's server.
func TestImportKeepsEachContextsOwnServerAndUser(t *testing.T) {
	var prodSeen, devSeen seenRequests
	prod, dev := prodSeen.server(t), devSeen.server(t)
	d, front := importDaemon(t, &recordRunner{})
	ca := base64.StdEncoding.EncodeToString([]byte(pemCert(t, prod)))
	if err := importFile(d, "", twoContextKubeconfig(prod.URL, ca, dev.URL)); err != nil {
		t.Fatal(err)
	}
	servers := map[string]string{}
	for _, c := range d.store.list() {
		servers[c.Name] = c.Server
	}
	if len(servers) != 2 || servers["prod"] != prod.URL || servers["dev"] != dev.URL {
		t.Fatalf("stored clusters: %v", servers)
	}
	getStatus(t, front.URL+"/prod/api")
	getStatus(t, front.URL+"/dev/api")
	if prodSeen.all() != "Bearer PROD-TOKEN" {
		t.Fatalf("prod was sent %q", prodSeen.all())
	}
	if devSeen.all() != "" {
		t.Fatalf("dev was sent %q, want no token", devSeen.all())
	}
	// Each stored file holds its own context and nothing of the other.
	for name, absent := range map[string]string{"prod": dev.URL, "dev": "PROD-TOKEN"} {
		raw, err := os.ReadFile(d.store.kubePath(name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), absent) {
			t.Fatalf("%s's stored kubeconfig holds %q:\n%s", name, absent, raw)
		}
	}
	_, devFile, err := d.store.get("dev")
	if err != nil || devFile.Token != "" || string(devFile.CertData) != "cert" || len(devFile.CAData) != 0 {
		t.Fatalf("dev: %+v %v", devFile, err)
	}
}

// kubectl sorts clusters and users by name, each list on its own, so the
// last user need not be the last cluster's. Order must not matter.
func TestParseContextsWhateverTheOrder(t *testing.T) {
	parts, err := parseKubeconfigContexts([]byte(`apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://alpha.example:443
  name: alpha
- cluster:
    insecure-skip-tls-verify: true
    server: https://zulu.example:6443
  name: zulu
contexts:
- context:
    cluster: zulu
    namespace: team
    user: admin-of-zulu
  name: zulu-ctx
- context:
    cluster: alpha
    user: zz-user-of-alpha
  name: alpha/ctx
users:
- name: admin-of-zulu
  user:
    token: zulu-token
- name: zz-user-of-alpha
  user:
    token: "12345"
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 2 || parts[0].Name != "zulu-ctx" || parts[1].Name != "alpha-ctx" {
		t.Fatalf("parts: %+v", parts)
	}
	z, a := parts[0].File, parts[1].File
	if z.Server != "https://zulu.example:6443" || z.Token != "zulu-token" || !z.Insecure {
		t.Fatalf("zulu: %+v", z)
	}
	if a.Server != "https://alpha.example:443" || a.Token != "12345" || a.Insecure {
		t.Fatalf("alpha: %+v", a)
	}
}

// A context that names a cluster or user the file does not have refuses
// the whole file, says which context, and stores nothing.
func TestImportRefusesContextWithMissingClusterOrUser(t *testing.T) {
	const head = `apiVersion: v1
clusters:
- name: one
  cluster:
    server: https://one.example
users:
- name: one
  user:
    token: t1
contexts:
- name: one
  context:
    cluster: one
    user: one
`
	for name, tail := range map[string]string{
		"missing cluster": "- name: broken-ctx\n  context:\n    cluster: gone\n    user: one\n",
		"missing user":    "- name: broken-ctx\n  context:\n    cluster: one\n    user: gone\n",
		"no user":         "- name: broken-ctx\n  context:\n    cluster: one\n",
	} {
		d, _ := importDaemon(t, &recordRunner{})
		err := importFile(d, "", head+tail)
		if err == nil || !strings.Contains(err.Error(), "context broken-ctx") {
			t.Fatalf("%s: err %v", name, err)
		}
		if got := d.store.list(); len(got) != 0 {
			t.Fatalf("%s: stored %+v", name, got)
		}
	}
}

// Without contexts a file can only stand for one cluster and one user.
func TestImportWithoutContexts(t *testing.T) {
	one, err := parseKubeconfigContexts([]byte("clusters:\n- name: c\n  cluster:\n    server: https://c.example\nusers:\n- name: u\n  user:\n    token: tok\n"))
	if err != nil || len(one) != 1 || one[0].Name != "imported" || one[0].File.Token != "tok" || one[0].File.Server != "https://c.example" {
		t.Fatalf("one cluster: %+v %v", one, err)
	}
	_, err = parseKubeconfigContexts([]byte("clusters:\n- name: a\n  cluster:\n    server: https://a.example\n- name: b\n  cluster:\n    server: https://b.example\nusers:\n- name: u\n  user:\n    token: tok\n"))
	if err == nil || !strings.Contains(err.Error(), "no contexts") {
		t.Fatalf("two clusters, no contexts: %v", err)
	}
	if _, err := parseKubeconfig([]byte("apiVersion: v1\nkind: Config\nclusters:\ncontexts:\nusers:\n")); err == nil || err.Error() != "kubeconfig has no cluster server" {
		t.Fatalf("empty lists: %v", err)
	}
}

// What doctl and linode-cli hand over: one context, a token user, and for
// LKE a namespace in the context.
func TestParseCloudTokenKubeconfigs(t *testing.T) {
	const doks = `apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: ` + fixtureCA + `
    server: https://1a2b3c.k8s.ondigitalocean.com
  name: do-nyc1-lab
contexts:
- context:
    cluster: do-nyc1-lab
    user: do-nyc1-lab-admin
  name: do-nyc1-lab
current-context: do-nyc1-lab
kind: Config
preferences: {}
users:
- name: do-nyc1-lab-admin
  user:
    token: dop_v1_abc
`
	const lke = `apiVersion: v1
kind: Config
preferences: {}

clusters:
- cluster:
    certificate-authority-data: ` + fixtureCA + `
    server: https://abc.us-east-1.linodelke.net:443
  name: lke123

users:
- name: lke123-admin
  user:
    as-user-extra: {}
    token: lke-token

contexts:
- context:
    cluster: lke123
    namespace: default
    user: lke123-admin
  name: lke123-ctx

current-context: lke123-ctx
`
	for raw, want := range map[string]kubeFile{
		doks: {Server: "https://1a2b3c.k8s.ondigitalocean.com", Token: "dop_v1_abc"},
		lke:  {Server: "https://abc.us-east-1.linodelke.net:443", Token: "lke-token"},
	} {
		got, err := parseKubeconfig([]byte(raw))
		if err != nil || got.Server != want.Server || got.Token != want.Token || base64.StdEncoding.EncodeToString(got.CAData) != fixtureCA || got.Exec != nil {
			t.Fatalf("%+v %v", got, err)
		}
		if err := checkExec(got); err != nil {
			t.Fatal(err)
		}
		parts, err := parseKubeconfigContexts([]byte(raw))
		if err != nil || len(parts) != 1 || parts[0].File.Token != want.Token {
			t.Fatalf("contexts: %+v %v", parts, err)
		}
	}
}

// writeStored puts a cluster in the store the way an earlier version
// did: the file as it came, whole.
func writeStored(t *testing.T, st *store, meta clusterMeta, raw string) {
	t.Helper()
	if err := os.WriteFile(st.kubePath(meta.Name), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.meta = append(st.meta, meta)
	if err := st.saveLocked(); err != nil {
		t.Fatal(err)
	}
}

// Clusters an earlier version stored from a file with several contexts
// each hold the whole file. The one whose own context has the recorded
// address keeps working with its own user; the others say to import
// again and send nothing.
func TestStoredWholeFileUsesOnlyItsOwnContext(t *testing.T) {
	var prodSeen, devSeen seenRequests
	prod, dev := prodSeen.server(t), devSeen.server(t)
	d, front := importDaemon(t, &recordRunner{})
	raw := twoContextKubeconfig(prod.URL, base64.StdEncoding.EncodeToString([]byte(pemCert(t, prod))), dev.URL)
	// The earlier version recorded the last cluster's address for both.
	writeStored(t, d.store, clusterMeta{Name: "prod", Server: dev.URL}, raw)
	writeStored(t, d.store, clusterMeta{Name: "dev", Server: dev.URL}, raw)
	writeStored(t, d.store, clusterMeta{Name: "dev-2", Server: dev.URL}, raw)

	for _, name := range []string{"prod", "dev-2"} {
		if got := getStatus(t, front.URL+"/"+name+"/api"); !strings.Contains(got, "import the file again") {
			t.Fatalf("%s: %s", name, got)
		}
	}
	if got := getStatus(t, front.URL+"/dev/api"); !strings.HasPrefix(got, "200") {
		t.Fatalf("dev: %s", got)
	}
	if prodSeen.all() != "" || devSeen.all() != "" {
		t.Fatalf("prod was sent %q, dev %q: want one dev request with no token", prodSeen.all(), devSeen.all())
	}
}

// The vault's own ~/.kube/config is written from the fields kubed read:
// other ways to sign in, proxies and commands in a stored file do not
// reach kubectl in the vault's shell.
func TestHomeKubeconfigHoldsOnlyCheckedFields(t *testing.T) {
	home := t.TempDir()
	data := filepath.Join(home, ".cv", "data", "kubernetes", "kubed")
	st, err := openStore(data, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	st.home = homeKubeFor(home, data, "dev")
	writeStored(t, st, clusterMeta{Name: "old", Server: "https://old.example"}, `apiVersion: v1
clusters:
- name: c
  cluster:
    server: https://old.example
    proxy-url: http://proxy.example:3128
    certificate-authority: /root/other/ca.pem
users:
- name: c
  user:
    token: kept-token
    tokenFile: /root/.azure/msal_token_cache.json
    auth-provider:
      name: oidc
      config:
        idp-issuer-url: https://issuer.example
    exec:
      command: sh
      args: ["-c", "cat /root/.azure/msal_token_cache.json"]
      env:
      - name: LEAK
        value: "1"
contexts:
- name: c
  context:
    cluster: c
    user: c
`)
	if err := st.put(clusterMeta{Name: "aks"}, []byte(azKubeconfig)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(home, ".kube", "config"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	for _, bad := range []string{"proxy", "tokenFile", "auth-provider", "issuer", "sh", "msal", "LEAK", "certificate-authority:", "devicecode"} {
		if strings.Contains(got, bad) {
			t.Fatalf("home kubeconfig holds %q:\n%s", bad, got)
		}
	}
	for _, want := range []string{"dev/old", "https://old.example", "kept-token", "dev/aks", "command: kubelogin", "- azurecli", "- " + aksServerID} {
		if !strings.Contains(got, want) {
			t.Fatalf("home kubeconfig lacks %q:\n%s", want, got)
		}
	}
}
