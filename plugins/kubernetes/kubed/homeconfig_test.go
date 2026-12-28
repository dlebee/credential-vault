package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// Inside a vault, the shell's kubectl reads ~/.kube/config: it must list
// every cluster as <vault>/<cluster>, keep the chosen context, and go
// away when the last cluster is removed.
func TestHomeKubeconfig(t *testing.T) {
	home := t.TempDir()
	data := filepath.Join(home, ".cv", "data", "kubernetes", "kubed")
	st, err := openStore(data, func() time.Time { return time.Unix(0, 0) })
	if err != nil {
		t.Fatal(err)
	}
	st.home = homeKubeFor(home, data, "dev")
	if st.home == nil {
		t.Fatal("home kubeconfig off inside the vault layout")
	}
	for _, c := range []struct{ name, server string }{
		{"cloud-prod", "https://cloud-prod.example.com:443"},
		{"lke-dev", "https://lke-dev.example.com:6443"},
	} {
		if err := st.put(clusterMeta{Name: c.name}, []byte(sampleKubeconfig(c.server, "tok-"+c.name, ""))); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(home, ".kube", "config")
	read := func() map[string]any {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	doc := read()
	raw, _ := os.ReadFile(path)
	for _, want := range []string{"dev/cloud-prod", "dev/lke-dev", "https://lke-dev.example.com:6443", "tok-cloud-prod"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("merged kubeconfig lacks %q:\n%s", want, raw)
		}
	}
	if doc["current-context"] != "dev/cloud-prod" {
		t.Fatalf("current-context %v", doc["current-context"])
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}

	// kubectl config use-context sticks across a rewrite.
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), "current-context: dev/cloud-prod", "current-context: dev/lke-dev", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.put(clusterMeta{Name: "doks-lab"}, []byte(sampleKubeconfig("https://doks.example.com", "tok-doks", ""))); err != nil {
		t.Fatal(err)
	}
	if doc = read(); doc["current-context"] != "dev/lke-dev" {
		t.Fatalf("chosen context lost: %v", doc["current-context"])
	}

	if err := st.remove([]string{"cloud-prod", "lke-dev", "doks-lab"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("kubeconfig left after the last cluster went: %v", err)
	}
}

// A test or tool run on the Mac (data folder outside HOME) must never
// write the user's own ~/.kube/config.
func TestHomeKubeconfigOffOutsideVault(t *testing.T) {
	if homeKubeFor("/Users/someone", "/var/folders/x/data/kubernetes/kubed", "dev") != nil {
		t.Fatal("enabled with the data folder outside HOME")
	}
	if homeKubeFor("", "/root/.cv/data/kubernetes/kubed", "dev") != nil {
		t.Fatal("enabled with no HOME")
	}
	if homeKubeFor("/root", "/root/.cv/data/kubernetes/kubed", "dev") == nil {
		t.Fatal("off inside the vault layout")
	}
}

// Clusters stored before the merged file existed are written when the
// plugin starts, with no add or remove.
func TestHomeKubeconfigAtStart(t *testing.T) {
	home := t.TempDir()
	data := filepath.Join(home, ".cv", "data", "kubernetes", "kubed")
	clock := func() time.Time { return time.Unix(0, 0) }
	st, err := openStore(data, clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.put(clusterMeta{Name: "old-cluster"}, []byte(sampleKubeconfig("https://old.example.com", "tok-old", ""))); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".kube", "config")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("written before the plugin knew HOME")
	}
	st2, err := openStore(data, clock)
	if err != nil {
		t.Fatal(err)
	}
	st2.home = homeKubeFor(home, data, "dev")
	st2.writeHome()
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), "dev/old-cluster") {
		t.Fatalf("not written at start: %v\n%s", err, raw)
	}
}

// Removing clusters reports only addresses no remaining cluster uses.
func TestUnusedHosts(t *testing.T) {
	before := []clusterMeta{
		{Name: "a", Host: "a.example.com"},
		{Name: "b", Host: "shared.example.com"},
		{Name: "c", Host: "shared.example.com:443"},
		{Name: "d", Host: "d.example.com:6443"},
	}
	after := []clusterMeta{{Name: "c", Host: "shared.example.com:443"}}
	got := strings.Join(unusedHosts(before, after), ",")
	if got != "a.example.com:443,d.example.com:6443" {
		t.Fatalf("unused %s", got)
	}
}
