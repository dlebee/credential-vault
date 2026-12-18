//go:build darwin && integration

package main

import (
	"bufio"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/keystore/fake"
	"github.com/dlebee/credential-vault/src/core/vault"
	"github.com/dlebee/credential-vault/src/platform"
)

// An empty vault, plugins added one by one, the cluster picker's
// "not signed in" answer, and removing a cluster. Only Touch ID is faked.
func TestClusterPickerInRealVault(t *testing.T) {
	imgs, _ := filepath.Abs("../../../build/images")
	if _, err := os.Stat(imgs + "/base.ext4"); err != nil {
		t.Skip("no vault images")
	}
	t.Setenv("CV_IMAGES", imgs)
	home, _ := os.MkdirTemp("/tmp", "cvk") // short path: unix socket names are limited to 104 bytes
	defer os.RemoveAll(home)
	t.Setenv("CV_HOME", home)
	testAllowRun = true
	vault.Use(&fake.Store{})
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go runEngine(inR, outW, audit.Log{Path: filepath.Join(vault.Home(), "audit.log")}, platform.StartVault)
	s := &session{t: t, in: inW, out: bufio.NewScanner(outR)}

	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})

	// A new vault starts empty: no plugins, no network rules.
	if r := s.do(request{Op: "create", Vault: "empty"}); !r.OK {
		t.Fatalf("create: %+v", r)
	}
	v := s.do(request{Op: "status"}).Vaults[0]
	t.Logf("empty vault: providers=%v rules=%v", v.Providers, v.Rules)
	if len(v.Providers) != 0 || len(v.Rules) != 0 {
		t.Fatalf("a new vault isn't empty: %+v", v)
	}
	if r := s.do(request{Op: "unlock", Vault: "empty"}); !r.OK {
		t.Fatalf("unlock: %+v", r)
	}
	if r := s.do(request{Op: "run", Vault: "empty", Argv: []string{"curl", "-sS", "--max-time", "10", "https://management.azure.com/"}}); r.OK {
		t.Fatal("an empty vault reached management.azure.com")
	}
	t.Logf("empty vault, curl management.azure.com: %q", s.lines)
	// ... and has no plugin tools at all.
	s.do(request{Op: "run", Vault: "empty", Argv: []string{"sh", "-c", "for t in az kubectl kubelogin gh doctl linode-cli; do command -v $t || echo no-$t; done; ls /root/.cv/tools 2>&1"}})
	t.Logf("empty vault tools: %q", s.lines)
	if strings.Join(s.lines, " ") != "no-az no-kubectl no-kubelogin no-gh no-doctl no-linode-cli ls: cannot access '/root/.cv/tools': No such file or directory" {
		t.Fatalf("an empty vault has tools: %q", s.lines)
	}
	if r := s.do(request{Op: "kube-import", Vault: "empty", Content: "apiVersion: v1\nkind: Config\n"}); r.OK {
		t.Fatal("kube-import without the Kubernetes plugin")
	}

	// Add Kubernetes: no fixed hosts; a cluster's address waits for approval.
	servePins(t, "kube-context", "azure-cli")
	addPlugins(t, s, "empty", "kube-context")
	fakeCluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer fakeCluster.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fakeCluster.Certificate().Raw})
	kc := fmt.Sprintf("apiVersion: v1\nkind: Config\nclusters:\n- name: fake\n  cluster:\n    server: %s\n    certificate-authority-data: %s\n- name: other\n  cluster:\n    server: https://other.example:6443\nusers:\n- name: u\n  user:\n    token: vault-only-token\n- name: u2\n  user:\n    token: other-token\ncontexts:\n- name: fake\n  context: {cluster: fake, user: u}\n- name: other\n  context: {cluster: other, user: u2}\ncurrent-context: fake\n",
		fakeCluster.URL, base64.StdEncoding.EncodeToString(caPEM))
	if r := s.do(request{Op: "kube-import", Vault: "empty", Content: kc}); !r.OK {
		t.Fatalf("kube-import: %+v", r)
	}
	r = s.do(request{Op: "kube-contexts", Vault: "empty"})
	clusterHost := strings.TrimPrefix(fakeCluster.URL, "https://")
	t.Logf("after kube-import: contexts=%v pending=%v", r.Contexts, r.Pending)
	if len(r.Contexts) != 2 || len(r.Pending) != 2 || r.Pending[0] != clusterHost {
		t.Fatalf("kube-contexts: %+v", r)
	}
	if a := s.do(request{Op: "approve-hosts", Vault: "empty", Hosts: r.Pending}); !a.OK {
		t.Fatalf("approve: %+v", a)
	}
	v = s.do(request{Op: "status"}).Vaults[0]
	var hosts []string
	for _, rule := range v.Rules {
		hosts = append(hosts, rule.Host)
	}
	t.Logf("with kube-context and two approved clusters: rules=%v", hosts)
	if len(hosts) != 2 || hosts[0] != clusterHost || hosts[1] != "other.example:6443" {
		t.Fatalf("rules: %v", hosts)
	}

	// Add Azure CLI: its hosts join the rules, and the picker says it isn't signed in.
	addPlugins(t, s, "empty", "azure-cli")
	v = s.do(request{Op: "status"}).Vaults[0]
	t.Logf("with azure-cli: %d rules", len(v.Rules))
	if len(v.Rules) != 5 {
		t.Fatalf("rules after adding Azure CLI: %+v", v.Rules)
	}
	r = s.do(request{Op: "cluster-sources", Vault: "empty"})
	t.Logf("cluster-sources: %+v", r.Sources)
	if !r.OK || len(r.Sources) != 1 || r.Sources[0].Provider != "azure-cli" || !r.Sources[0].NotSignedIn {
		t.Fatalf("cluster-sources should say azure-cli isn't signed in: %+v", r)
	}

	// Remove one cluster: its context, cluster and user leave the kubeconfig,
	// and its address leaves the vault's rules.
	r = s.do(request{Op: "cluster-remove", Vault: "empty", Context: "fake"})
	if !r.OK || len(r.Contexts) != 1 || r.Contexts[0] != "other" {
		t.Fatalf("cluster-remove: %+v", r)
	}
	v = s.do(request{Op: "status"}).Vaults[0]
	hosts = nil
	for _, rule := range v.Rules {
		hosts = append(hosts, rule.Host)
	}
	t.Logf("rules after removing cluster fake: %v", hosts)
	if strings.Contains(strings.Join(hosts, " "), clusterHost) || !strings.Contains(strings.Join(hosts, " "), "other.example:6443") {
		t.Fatalf("cluster-remove left its address or dropped another: %v", hosts)
	}
	if r := s.do(request{Op: "run", Vault: "empty", Argv: []string{"curl", "-sS", "-k", "--max-time", "10", fakeCluster.URL}}); r.OK {
		t.Fatalf("the vault still reaches the removed cluster: %q", s.lines)
	}
	t.Logf("curl to the removed cluster: %q", s.lines)
	s.do(request{Op: "run", Vault: "empty", Argv: []string{"kubectl", "config", "get-clusters"}})
	t.Logf("clusters left: %q", s.lines)
	if strings.Contains(strings.Join(s.lines, " "), "fake") {
		t.Fatalf("cluster fake still in the kubeconfig: %q", s.lines)
	}
	s.do(request{Op: "run", Vault: "empty", Argv: []string{"kubectl", "config", "get-users"}})
	t.Logf("users left: %q", s.lines)
	if strings.Contains(strings.Join(s.lines, "\n"), "\nu\n") || !strings.Contains(strings.Join(s.lines, " "), "u2") {
		t.Fatalf("users: %q", s.lines)
	}
	got := 0
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.kube" && (e.Detail["event"] == "clusters listed" || e.Detail["event"] == "cluster removed") && e.Result == "ok" {
			got++
		}
	}
	if got != 2 {
		t.Fatalf("cluster ops in the audit log: %d", got)
	}
	s.do(request{Op: "lock", Vault: "empty"})
}
