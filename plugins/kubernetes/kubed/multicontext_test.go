package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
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

// importFile imports kube and, as the tab does once the person approved
// the new addresses, confirms the clusters whose certificate is not checked.
func importFile(d *daemon, name, kube string) error {
	_, _, err := importResult(d, name, kube)
	return err
}

// importResult is importFile that also returns the names stored and the
// lines about the contexts left out.
func importResult(d *daemon, name, kube string) (added, failed []string, err error) {
	res, err := d.importKubeconfig(base64.StdEncoding.EncodeToString([]byte(kube)), name)
	if err != nil {
		return nil, nil, err
	}
	var unchecked []string
	for _, c := range d.store.list() {
		if c.CertUnconfirmed {
			unchecked = append(unchecked, c.Name)
		}
	}
	if _, err := d.store.confirm(unchecked); err != nil {
		return nil, nil, err
	}
	raw, _ := json.Marshal(res)
	var out struct {
		Added []struct {
			Name string `json:"name"`
		} `json:"added"`
		Failed []string `json:"failed"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, nil, err
	}
	for _, a := range out.Added {
		added = append(added, a.Name)
	}
	return added, out.Failed, nil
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
	parts, _, err := parseKubeconfigContexts([]byte(`apiVersion: v1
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

// A context that names a cluster or user the file does not have is left
// out and named with its reason. The file's other context is stored.
func TestImportLeavesOutAContextWithMissingClusterOrUser(t *testing.T) {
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
	for name, tc := range map[string]struct{ tail, want string }{
		"missing cluster": {"- name: broken-ctx\n  context:\n    cluster: gone\n    user: one\n", `broken-ctx: cluster "gone" is not in the file`},
		"missing user":    {"- name: broken-ctx\n  context:\n    cluster: one\n    user: gone\n", `broken-ctx: user "gone" is not in the file`},
		"no user":         {"- name: broken-ctx\n  context:\n    cluster: one\n", "broken-ctx: it names no user"},
	} {
		d, _ := importDaemon(t, &recordRunner{})
		added, failed, err := importResult(d, "", head+tc.tail)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(added) != 1 || added[0] != "one" || len(failed) != 1 || failed[0] != tc.want {
			t.Fatalf("%s: added %v, failed %q", name, added, failed)
		}
		if got := d.store.list(); len(got) != 1 || got[0].Name != "one" || got[0].Server != "https://one.example" {
			t.Fatalf("%s: stored %+v", name, got)
		}
		// Alone in its file, the same context refuses the file and says why.
		d, _ = importDaemon(t, &recordRunner{})
		alone := strings.Replace(head, "- name: one\n  context:\n    cluster: one\n    user: one\n", "", 1) + tc.tail
		err = importFile(d, "", alone)
		if err == nil || err.Error() != "context "+tc.want {
			t.Fatalf("%s alone: err %v", name, err)
		}
		if got := d.store.list(); len(got) != 0 {
			t.Fatalf("%s alone: stored %+v", name, got)
		}
	}
}

// A person's usual kubeconfig holds contexts for several clouds. The
// ones kubed cannot use are left out, each named with its reason, and the
// others are stored. Nothing of a refused context is stored or used.
func TestImportStoresTheContextsThatPassAndNamesTheOthers(t *testing.T) {
	var seen seenRequests
	srv := seen.server(t)
	ca := base64.StdEncoding.EncodeToString([]byte(pemCert(t, srv)))
	notCA := base64.StdEncoding.EncodeToString([]byte("not a certificate"))
	kube := `apiVersion: v1
kind: Config
clusters:
- name: do
  cluster:
    server: ` + srv.URL + `
    certificate-authority-data: ` + ca + `
- name: eks
  cluster:
    server: https://ABC.gr7.us-east-1.eks.amazonaws.com
- name: gke
  cluster:
    server: https://34.1.2.3
- name: aks
  cluster:
    server: https://aks-dns-1.hcp.eastus.azmk8s.io:443
- name: not-aks
  cluster:
    server: https://aks.internal.example
- name: bad-ca
  cluster:
    server: https://bad-ca.example
    certificate-authority-data: ` + notCA + `
users:
- name: do
  user:
    token: ` + prodToken + `
- name: eks
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: aws
      args: [eks, get-token, --cluster-name, x]
- name: gke
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: gke-gcloud-auth-plugin
      provideClusterInfo: true
- name: azure
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: kubelogin
      args: [get-token, --login, azurecli, --server-id, ` + aksServerID + `]
contexts:
- name: eks
  context: {cluster: eks, user: eks}
- name: do
  context: {cluster: do, user: do}
- name: gke
  context: {cluster: gke, user: gke}
- name: old
  context: {cluster: gone, user: do}
- name: aks
  context: {cluster: aks, user: azure}
- name: not-aks
  context: {cluster: not-aks, user: azure}
- name: ..
  context: {cluster: do, user: do}
- name: bad-ca
  context: {cluster: bad-ca, user: do}
- name: no-user
  context: {cluster: do}
current-context: eks
`
	run := &recordRunner{}
	d, front := importDaemon(t, run)
	added, failed, err := importResult(d, "", kube)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(added, ",") != "do,aks" {
		t.Fatalf("added %v", added)
	}
	want := []string{
		"eks: the sign-in command in this kubeconfig is not supported: only kubelogin get-token (for AKS) can be used",
		"gke: the sign-in command in this kubeconfig is not supported: only kubelogin get-token (for AKS) can be used",
		`old: cluster "gone" is not in the file`,
		"not-aks: this kubeconfig asks for an Azure sign-in, but its address is not an AKS address",
		"bad-ca: the certificate authority in this kubeconfig cannot be read",
		"no-user: it names no user",
		"..: a cluster name cannot be only dots: give it another name",
	}
	if strings.Join(failed, "\n") != strings.Join(want, "\n") {
		t.Fatalf("failed:\n%s\nwant:\n%s", strings.Join(failed, "\n"), strings.Join(want, "\n"))
	}
	var stored []string
	for _, c := range d.store.list() {
		stored = append(stored, c.Name+"="+c.Server)
	}
	if strings.Join(stored, ",") != "aks=https://aks-dns-1.hcp.eastus.azmk8s.io:443,do="+srv.URL {
		t.Fatalf("stored %v", stored)
	}
	// The stored context works with its own token; a refused one is not there.
	if got := getStatus(t, front.URL+"/do/api"); !strings.HasPrefix(got, "200") || seen.all() != "Bearer "+prodToken {
		t.Fatalf("do: %s, the server saw %q", got, seen.all())
	}
	for _, name := range []string{"eks", "gke", "old", "not-aks", "bad-ca", "no-user"} {
		if got := getStatus(t, front.URL+"/"+name+"/api"); !strings.HasPrefix(got, "404") {
			t.Fatalf("%s answers %s", name, got)
		}
	}
	if len(run.ran()) != 0 {
		t.Fatalf("ran %v", run.ran())
	}

	// No context can be used: nothing is stored, and the message is the
	// first one's reason.
	d, _ = importDaemon(t, run)
	none := strings.Replace(strings.Replace(kube, "- name: do\n  context: {cluster: do, user: do}\n", "", 1), "- name: aks\n  context: {cluster: aks, user: azure}\n", "", 1)
	err = importFile(d, "", none)
	if err == nil || err.Error() != "context eks: the sign-in command in this kubeconfig is not supported: only kubelogin get-token (for AKS) can be used (and 6 more contexts that cannot be used)" {
		t.Fatalf("no usable context: %v", err)
	}
	if got := d.store.list(); len(got) != 0 {
		t.Fatalf("stored %+v", got)
	}

	// Not a kubeconfig, or two clusters of one name: refused whole, also
	// when a context of the file could be used.
	for name, file := range map[string]string{
		"not YAML":               "{{{ not a kubeconfig",
		"a list":                 "- a\n- b\n",
		"clusters is a word":     strings.Replace(kube, "clusters:\n", "clusters: none\nold-clusters:\n", 1),
		"two clusters named eks": strings.Replace(kube, "- name: gke\n  cluster:", "- name: eks\n  cluster:", 1),
		"two users named eks":    strings.Replace(kube, "- name: gke\n  user:", "- name: eks\n  user:", 1),
	} {
		d, _ = importDaemon(t, run)
		if err := importFile(d, "", file); err == nil {
			t.Fatalf("%s: imported", name)
		}
		if got := d.store.list(); len(got) != 0 {
			t.Fatalf("%s: stored %+v", name, got)
		}
	}
}

// A file with very many unusable contexts gives a list short enough to
// show, and a context's name is shown cut to the length of a cluster name.
func TestImportKeepsTheListOfRefusedContextsShort(t *testing.T) {
	kube := "apiVersion: v1\nclusters:\n- name: one\n  cluster:\n    server: https://one.example\nusers:\n- name: one\n  user:\n    token: t1\ncontexts:\n- name: one\n  context: {cluster: one, user: one}\n"
	kube += "- name: " + strings.Repeat("x", 500) + "\n  context: {cluster: gone, user: one}\n"
	for i := 0; i < 300; i++ {
		kube += fmt.Sprintf("- name: broken-%d\n  context: {cluster: gone, user: one}\n", i)
	}
	d, _ := importDaemon(t, &recordRunner{})
	added, failed, err := importResult(d, "", kube)
	if err != nil || len(added) != 1 {
		t.Fatalf("added %v: %v", added, err)
	}
	if len(failed) != maxFailedShown+1 || failed[len(failed)-1] != "and 281 more contexts" {
		t.Fatalf("failed has %d lines, the last is %q", len(failed), failed[len(failed)-1])
	}
	if want := strings.Repeat("x", 63) + `…: cluster "gone" is not in the file`; failed[0] != want {
		t.Fatalf("first line %q", failed[0])
	}
}

// Without contexts a file can only stand for one cluster and one user.
func TestImportWithoutContexts(t *testing.T) {
	one, _, err := parseKubeconfigContexts([]byte("clusters:\n- name: c\n  cluster:\n    server: https://c.example\nusers:\n- name: u\n  user:\n    token: tok\n"))
	if err != nil || len(one) != 1 || one[0].Name != "imported" || one[0].File.Token != "tok" || one[0].File.Server != "https://c.example" {
		t.Fatalf("one cluster: %+v %v", one, err)
	}
	_, _, err = parseKubeconfigContexts([]byte("clusters:\n- name: a\n  cluster:\n    server: https://a.example\n- name: b\n  cluster:\n    server: https://b.example\nusers:\n- name: u\n  user:\n    token: tok\n"))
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
		parts, _, err := parseKubeconfigContexts([]byte(raw))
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
