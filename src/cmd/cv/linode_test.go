package main

import (
	"strings"
	"testing"
)

const lkeClusters = `[
  {"id": 123456, "label": "lke-prod", "region": "ap-northeast", "k8s_version": "1.33", "status": "ready"},
  {"id": 7, "label": "lke-dev", "region": "us-east", "k8s_version": "1.32"}
]`

func TestLinodeClusters(t *testing.T) {
	s := ready(t, "linode", "kube-context")
	s.runner.script = func(argv []string) ([]string, int, bool) {
		if joined(argv) == "linode-cli lke clusters-list --json" {
			return strings.Split(lkeClusters, "\n"), 0, true
		}
		return nil, 0, false
	}
	r := s.do(request{Op: "cluster-sources", Vault: "dev"})
	if !r.OK || len(r.Sources) != 1 || r.Sources[0].Provider != "linode" || !r.Sources[0].SignedIn {
		t.Fatalf("sources: %+v", r)
	}
	g := r.Sources[0].Groups[0]
	if g.Name != "Linode" || len(g.Clusters) != 2 {
		t.Fatalf("group: %+v", g)
	}
	if c := g.Clusters[0]; c.ID != "123456" || c.Name != "lke-prod" || c.Location != "ap-northeast" || c.Version != "1.33" {
		t.Fatalf("cluster: %+v", c)
	}

	// Adding: the kubeconfig is fetched, decoded and merged inside the
	// vault; the command's output never carries it.
	s.runner.ran = nil
	r = s.do(request{Op: "cluster-add", Vault: "dev", Clusters: []cluster{
		{Provider: "linode", Name: "lke-prod", ID: "123456"},
		{Provider: "linode", Name: "bad", ID: "12; rm -rf /"},
	}})
	if !r.OK || len(r.Failed) != 1 || !strings.Contains(r.Failed[0], "bad") {
		t.Fatalf("cluster-add: %+v", r)
	}
	var script []string
	for _, a := range s.runner.ran {
		if len(a) >= 5 && a[0] == "/bin/sh" && a[3] == "linode-add" {
			script = a
		}
	}
	if script == nil || script[4] != "123456" || !strings.Contains(script[2], `linode-cli lke kubeconfig-view "$1" --text --no-headers > "$f.b64"`) ||
		!strings.Contains(script[2], `base64 -d "$f.b64" > "$f"`) || !strings.Contains(script[2], "kubectl config view --flatten --raw > /root/.kube/config.new") {
		t.Fatalf("linode add: %q", script)
	}
	for _, a := range s.runner.ran {
		if strings.Contains(joined(a), "rm -rf") {
			t.Fatalf("an unsafe ID reached a command: %v", a)
		}
	}
}

func TestLinodeNotSignedIn(t *testing.T) {
	s := ready(t, "linode")
	for _, out := range [][]string{
		{"Welcome to the Linode CLI.  This will walk you through some initial setup.", "EOFError: EOF when reading a line"},
		{"Request failed: 401", "errors: Invalid Token"},
	} {
		s.runner.script = func(argv []string) ([]string, int, bool) { return out, 1, true }
		r := s.do(request{Op: "cluster-sources", Vault: "dev"})
		if !r.OK || len(r.Sources) != 1 || !r.Sources[0].NotSignedIn {
			t.Fatalf("%q: %+v", out, r)
		}
	}
	s.runner.script = func(argv []string) ([]string, int, bool) {
		return []string{"Request failed: 500 server error"}, 1, true
	}
	if r := s.do(request{Op: "cluster-sources", Vault: "dev"}); r.Sources[0].NotSignedIn || r.Sources[0].Error == "" {
		t.Fatalf("a server error isn't 'not signed in': %+v", r.Sources[0])
	}
	s.runner.script = nil
	s.runner.ran = nil
	s.do(request{Op: "linode-account", Vault: "dev"})
	if len(s.runner.ran) != 1 || joined(s.runner.ran[0]) != "linode-cli account view --text --no-headers --format email" {
		t.Fatalf("linode-account ran %v", s.runner.ran)
	}
}

func TestLinodeTokenCommandsRefused(t *testing.T) {
	for _, argv := range [][]string{
		{"linode-cli", "lke", "kubeconfig-view", "123"},
		{"linode-cli", "get-kubeconfig", "--id", "1", "--dry-run"},
		{"linode-cli", "profile", "token-create", "--label", "x"},
		{"linode-cli", "object-storage", "keys-create", "--label", "k"},
		{"linode-cli", "account", "client-reset-secret", "abc"},
		{"linode-cli", "databases", "mysql-creds-view", "1"},
		{"linode-cli", "configure", "--token"},
	} {
		if !refused(argv) {
			t.Errorf("not refused: %v", argv)
		}
	}
	for _, argv := range [][]string{
		{"linode-cli", "account", "view", "--text"},
		{"linode-cli", "lke", "clusters-list", "--json"},
		{"linode-cli", "linodes", "list"},
	} {
		if refused(argv) {
			t.Errorf("refused: %v", argv)
		}
	}
	s := ready(t, "linode")
	if r := s.do(request{Op: "run", Vault: "dev", Argv: []string{"linode-cli", "lke", "kubeconfig-view", "1"}}); r.Kind != "refused" {
		t.Fatalf("run: %+v", r)
	}
}

// Removing a cluster drops its approved address, unless another cluster
// in the kubeconfig still uses it.
func TestClusterRemoveDropsItsAddress(t *testing.T) {
	s := ready(t, "kube-context")
	view := `{"kind":"Config",
	  "clusters":[
	    {"name":"c1","cluster":{"server":"https://123.ap-northeast-1.linodelke.net:443"}},
	    {"name":"c2","cluster":{"server":"https://shared.example"}},
	    {"name":"c3","cluster":{"server":"https://shared.example:443"}}],
	  "contexts":[
	    {"name":"a","context":{"cluster":"c1","user":"u1"}},
	    {"name":"b","context":{"cluster":"c2","user":"u2"}},
	    {"name":"c","context":{"cluster":"c3","user":"u3"}}]}`
	s.runner.script = func(argv []string) ([]string, int, bool) {
		if joined(argv) == "kubectl config view -o json" {
			return strings.Split(view, "\n"), 0, true
		}
		return nil, 0, false
	}
	s.do(request{Op: "approve-hosts", Vault: "dev", Hosts: []string{"123.ap-northeast-1.linodelke.net:443", "shared.example:443"}})
	if r := s.do(request{Op: "cluster-remove", Vault: "dev", Context: "a"}); !r.OK {
		t.Fatal(r.Error)
	}
	v := s.do(request{Op: "status"}).Vaults[0]
	if len(v.Rules) != 1 || v.Rules[0].Host != "shared.example:443" {
		t.Fatalf("rules after removing a: %+v", v.Rules)
	}
	last := s.runner.allowed[len(s.runner.allowed)-1]
	if strings.Join(last, ",") != "shared.example:443" {
		t.Fatalf("the running vault still allows: %v", last)
	}
	// c2's address is shared with c3: it stays.
	if r := s.do(request{Op: "cluster-remove", Vault: "dev", Context: "b"}); !r.OK {
		t.Fatal(r.Error)
	}
	if v := s.do(request{Op: "status"}).Vaults[0]; len(v.Rules) != 1 {
		t.Fatalf("a shared address was dropped: %+v", v.Rules)
	}
	found := false
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.kube" && e.Detail["address removed"] == "123.ap-northeast-1.linodelke.net:443" {
			found = true
		}
	}
	if !found {
		t.Fatal("address removal not audited")
	}
}
