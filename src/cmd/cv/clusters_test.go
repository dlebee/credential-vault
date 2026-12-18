package main

import (
	"strings"
	"testing"
)

// ready starts an engine with one unlocked vault holding providers.
func ready(t *testing.T, providers ...string) *session {
	s, _ := start(t)
	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	if r := s.do(request{Op: "create", Vault: "dev", Providers: providers}); !r.OK {
		t.Fatalf("create: %+v", r)
	}
	if r := s.do(request{Op: "unlock", Vault: "dev"}); !r.OK {
		t.Fatalf("unlock: %+v", r)
	}
	return s
}

func joined(argv []string) string { return strings.Join(argv, " ") }

func TestCreateEmptyVault(t *testing.T) {
	s, _ := start(t)
	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	if r := s.do(request{Op: "create", Vault: "empty"}); !r.OK {
		t.Fatalf("create with no plugins: %+v", r)
	}
	st := s.do(request{Op: "status"})
	if len(st.Vaults) != 1 || len(st.Vaults[0].Providers) != 0 || len(st.Vaults[0].Rules) != 0 {
		t.Fatalf("empty vault should have no plugins and no rules: %+v", st.Vaults)
	}
}

func TestSetProvidersAddAndRemove(t *testing.T) {
	s := ready(t, "azure-cli", "kube-context")
	if r := s.do(request{Op: "set-providers", Vault: "dev", Providers: []string{"azure-cli", "kube-context", "digitalocean"}}); !r.OK {
		t.Fatalf("add: %+v", r)
	}
	if v := s.do(request{Op: "status"}).Vaults[0]; len(v.Providers) != 3 || len(v.Rules) != 5 {
		t.Fatalf("after add: %+v", v)
	}
	if r := s.do(request{Op: "set-providers", Vault: "dev", Providers: []string{"kube-context"}}); !r.OK {
		t.Fatalf("remove: %+v", r)
	}
	v := s.do(request{Op: "status"}).Vaults[0]
	if len(v.Providers) != 1 || v.Providers[0] != "kube-context" || len(v.Rules) != 0 {
		t.Fatalf("after removing Azure and DigitalOcean: %+v", v)
	}
	if r := s.do(request{Op: "set-providers", Vault: "dev"}); !r.OK {
		t.Fatalf("remove all: %+v", r)
	}
	if v := s.do(request{Op: "status"}).Vaults[0]; len(v.Providers) != 0 {
		t.Fatalf("after removing all: %+v", v)
	}
}

func TestSetProvidersAsksForTouchID(t *testing.T) {
	s, fs := start(t)
	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	s.do(request{Op: "create", Vault: "dev"})
	fs.Deny = true
	if r := s.do(request{Op: "set-providers", Vault: "dev", Providers: []string{"azure-cli"}}); r.OK || r.Kind != "denied" {
		t.Fatalf("adding a plugin without Touch ID: %+v", r)
	}
	fs.Deny = false
	if v := s.do(request{Op: "status"}).Vaults[0]; len(v.Providers) != 0 {
		t.Fatalf("plugin added after a cancelled Touch ID: %+v", v)
	}
}

const azAccounts = `WARNING: something az says first
[
  {"id": "sub-1", "name": "Production", "state": "Enabled"},
  {"id": "sub-2", "name": "Broken", "state": "Enabled"},
  {"id": "sub-3", "name": "Empty", "state": "Enabled"}
]`

const aksSub1 = `[
  {"name": "prod-aks", "resourceGroup": "rg-prod", "location": "koreacentral", "kubernetesVersion": "1.30", "currentKubernetesVersion": "1.30.4"},
  {"name": "prod-aks-2", "resourceGroup": "rg-prod", "location": "eastus", "kubernetesVersion": "1.31"}
]`

const doctlClusters = `[
  {"id": "6f1c-uuid", "name": "doks-sgp", "region": "sgp1", "version": "1.31.1-do.0", "node_pools": []}
]`

func TestClusterSourcesParsing(t *testing.T) {
	s := ready(t, "azure-cli", "kube-context", "digitalocean")
	s.runner.script = func(argv []string) ([]string, int, bool) {
		switch a := joined(argv); {
		case strings.HasPrefix(a, "az account list"):
			return strings.Split(azAccounts, "\n"), 0, true
		case a == "az aks list --subscription sub-1 -o json":
			return strings.Split(aksSub1, "\n"), 0, true
		case a == "az aks list --subscription sub-2 -o json":
			return []string{"ERROR: (AuthorizationFailed) The client does not have authorization"}, 1, true
		case a == "az aks list --subscription sub-3 -o json":
			return []string{"[]"}, 0, true
		case a == "doctl kubernetes cluster list -o json":
			return strings.Split(doctlClusters, "\n"), 0, true
		}
		return nil, 0, false
	}
	r := s.do(request{Op: "cluster-sources", Vault: "dev"})
	if !r.OK || len(r.Sources) != 2 {
		t.Fatalf("cluster-sources: %+v", r)
	}
	az, do := r.Sources[0], r.Sources[1]
	if az.Provider != "azure-cli" || !az.SignedIn || len(az.Groups) != 3 {
		t.Fatalf("azure: %+v", az)
	}
	g := az.Groups[0]
	if g.Name != "Production" || g.ID != "sub-1" || len(g.Clusters) != 2 {
		t.Fatalf("subscription 1: %+v", g)
	}
	c := g.Clusters[0]
	if c.Name != "prod-aks" || c.ResourceGroup != "rg-prod" || c.Location != "koreacentral" || c.Version != "1.30.4" || c.Subscription != "sub-1" {
		t.Fatalf("cluster: %+v", c)
	}
	if g.Clusters[1].Version != "1.31" {
		t.Fatalf("version fallback: %+v", g.Clusters[1])
	}
	if az.Groups[1].Error == "" || !strings.Contains(az.Groups[1].Error, "AuthorizationFailed") || len(az.Groups[1].Clusters) != 0 {
		t.Fatalf("a failing subscription should carry its own error: %+v", az.Groups[1])
	}
	if az.Groups[2].Error != "" || len(az.Groups[2].Clusters) != 0 {
		t.Fatalf("empty subscription: %+v", az.Groups[2])
	}
	if do.Provider != "digitalocean" || !do.SignedIn || len(do.Groups) != 1 || len(do.Groups[0].Clusters) != 1 {
		t.Fatalf("digitalocean: %+v", do)
	}
	if dc := do.Groups[0].Clusters[0]; dc.ID != "6f1c-uuid" || dc.Name != "doks-sgp" || dc.Location != "sgp1" || dc.Version != "1.31.1-do.0" {
		t.Fatalf("doks cluster: %+v", dc)
	}
	// Filtered to one plugin.
	if r := s.do(request{Op: "cluster-sources", Vault: "dev", Provider: "digitalocean"}); len(r.Sources) != 1 || r.Sources[0].Provider != "digitalocean" {
		t.Fatalf("filtered: %+v", r.Sources)
	}
	found := false
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.kube" && e.Detail["event"] == "clusters listed" && e.Detail["clusters"] == "3" {
			found = true
		}
	}
	if !found {
		t.Fatal("cluster-sources not in the audit log")
	}
}

func TestClusterSourcesNotSignedIn(t *testing.T) {
	s := ready(t, "azure-cli", "digitalocean")
	s.runner.script = func(argv []string) ([]string, int, bool) {
		switch a := joined(argv); {
		case strings.HasPrefix(a, "az account list"):
			return []string{`Please run "az login" to access your accounts.`, "[]"}, 0, true
		case strings.HasPrefix(a, "doctl "):
			return []string{"Error: Unable to initialize DigitalOcean API client: access token is required. (hint: run 'doctl auth init')"}, 1, true
		}
		return nil, 0, false
	}
	r := s.do(request{Op: "cluster-sources", Vault: "dev"})
	if !r.OK || len(r.Sources) != 2 {
		t.Fatalf("%+v", r)
	}
	for _, src := range r.Sources {
		if !src.NotSignedIn || src.SignedIn || src.Error != "" || len(src.Groups) != 0 {
			t.Fatalf("%s should be marked not signed in: %+v", src.Provider, src)
		}
	}
	for _, a := range s.runner.ran {
		if joined(a) == "az aks list" || (len(a) > 2 && a[1] == "aks") {
			t.Fatalf("listed clusters without a sign-in: %v", a)
		}
	}
}

func TestClusterSourcesNeedsUnlockAndSkipsMissingPlugins(t *testing.T) {
	s := ready(t, "kube-context")
	if r := s.do(request{Op: "cluster-sources", Vault: "dev"}); !r.OK || len(r.Sources) != 0 {
		t.Fatalf("no cloud plugins: %+v", r)
	}
	s.do(request{Op: "lock", Vault: "dev"})
	if r := s.do(request{Op: "cluster-sources", Vault: "dev"}); r.Kind != "locked" {
		t.Fatalf("locked vault: %+v", r)
	}
}

func TestClusterAddRunsInVault(t *testing.T) {
	s := ready(t, "azure-cli", "digitalocean")
	picks := []cluster{
		{Provider: "azure-cli", Name: "prod-aks", Subscription: "sub-1", ResourceGroup: "rg-prod"},
		{Provider: "digitalocean", Name: "doks-sgp", ID: "6f1c-uuid"},
	}
	if r := s.do(request{Op: "cluster-add", Vault: "dev", Clusters: picks}); r.OK || !strings.Contains(r.Error, "Kubernetes") {
		t.Fatalf("cluster-add without the Kubernetes plugin: %+v", r)
	}
	s.do(request{Op: "set-providers", Vault: "dev", Providers: []string{"azure-cli", "digitalocean", "kube-context"}})
	s.runner.ran = nil
	r := s.do(request{Op: "cluster-add", Vault: "dev", Clusters: append(picks,
		cluster{Provider: "azure-cli", Name: "--evil", Subscription: "s", ResourceGroup: "g"})})
	if !r.OK || len(r.Failed) != 1 || !strings.Contains(r.Failed[0], "--evil") {
		t.Fatalf("cluster-add: %+v", r)
	}
	var cmds []string
	for _, a := range s.runner.ran {
		cmds = append(cmds, joined(a))
	}
	all := strings.Join(cmds, "\n")
	for _, want := range []string{
		"az aks get-credentials --subscription sub-1 -g rg-prod -n prod-aks --overwrite-existing",
		"doctl kubernetes cluster kubeconfig save 6f1c-uuid",
		"kubectl config get-contexts -o name",
	} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in:\n%s", want, all)
		}
	}
	if strings.Contains(all, "--evil") {
		t.Fatal("a flag-like name reached a command")
	}
}

func TestClusterRemove(t *testing.T) {
	s := ready(t, "kube-context")
	view := `{"kind":"Config","contexts":[
	  {"name":"a","context":{"cluster":"c1","user":"u1"}},
	  {"name":"b","context":{"cluster":"c2","user":"u1"}}]}`
	s.runner.script = func(argv []string) ([]string, int, bool) {
		if joined(argv) == "kubectl config view -o json" {
			return strings.Split(view, "\n"), 0, true
		}
		return nil, 0, false
	}
	if r := s.do(request{Op: "cluster-remove", Vault: "dev", Context: "zzz"}); r.OK {
		t.Fatal("removed a context that doesn't exist")
	}
	s.runner.ran = nil
	if r := s.do(request{Op: "cluster-remove", Vault: "dev", Context: "a"}); !r.OK {
		t.Fatalf("remove: %+v", r)
	}
	var cmds []string
	for _, a := range s.runner.ran {
		cmds = append(cmds, joined(a))
	}
	all := strings.Join(cmds, "\n")
	if !strings.Contains(all, "kubectl config delete-context a") || !strings.Contains(all, "kubectl config delete-cluster c1") {
		t.Fatalf("commands: %s", all)
	}
	if strings.Contains(all, "delete-user") {
		t.Fatalf("deleted a user context b still uses: %s", all)
	}
}

func TestCatalog(t *testing.T) {
	s, _ := start(t)
	r := s.do(request{Op: "catalog"})
	// Shell first; its git extra is not in the catalog (it's in Shell's tab).
	if !r.OK || len(r.Catalog) != 7 || r.Catalog[0].ID != "shell" || r.Catalog[1].ID != "azure-cli" || r.Catalog[5].ID != "digitalocean" || r.Catalog[6].ID != "linode" {
		t.Fatalf("catalog: %+v", r.Catalog)
	}
	if len(r.Catalog[1].Rules) != 3 || r.Catalog[2].Rules == nil || len(r.Catalog[2].Rules) != 0 || len(r.Catalog[0].Rules) != 0 {
		t.Fatalf("catalog rules: %+v", r.Catalog)
	}
	// Each tool plugin says what it installs and the runtimes it brings;
	// Git installs nothing into the vault.
	if r.Catalog[2].Version != "1.38.0" || r.Catalog[2].Tools[0] != "kubectl" || r.Catalog[4].Version != "" || r.Catalog[6].Tools[0] != "linode-cli" {
		t.Fatalf("catalog tools: %+v", r.Catalog)
	}
	rt := func(i int) string { return strings.Join(r.Catalog[i].Runtimes, ",") }
	if rt(0) != "libc,shell" || rt(1) != "certs,libc,python" || rt(2) != "certs" || rt(4) != "" || rt(5) != "certs" || rt(6) != "certs,libc,python" {
		t.Fatalf("catalog runtimes: %+v", r.Catalog)
	}
}
