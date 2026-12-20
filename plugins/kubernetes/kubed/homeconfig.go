package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"gopkg.in/yaml.v3"
)

// homeKube is where kubectl looks by default inside the vault: the vault
// shell and every tool share HOME, so a merged ~/.kube/config makes
// `kubectl get nodes` work in the shell with no setup.
type homeKube struct {
	path  string // <HOME>/.kube/config; empty turns it off
	vault string
}

// homeKubeFor turns the merged file on only inside a vault, where the
// plugin's data folder lives under the shared HOME (/root/.cv/data/...).
// A test run on the Mac has a data folder outside the user's real HOME,
// so it never touches the Mac's ~/.kube/config.
func homeKubeFor(home, dataDir, vault string) *homeKube {
	if home == "" || dataDir == "" || !filepath.IsAbs(home) {
		return nil
	}
	rel, err := filepath.Rel(home, dataDir)
	if err != nil || rel == "." || rel == ".." || len(rel) >= 3 && rel[:3] == "../" {
		return nil
	}
	return &homeKube{path: filepath.Join(home, ".kube", "config"), vault: vault}
}

// writeHome writes the merged file from the stored clusters, so clusters
// added before this plugin wrote it show up without an add or remove.
func (s *store) writeHome() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.writeHomeKubeconfigLocked()
}

const homeKubeHeader = "# Written by credential-vault's Kubernetes plugin from the clusters in this vault.\n" +
	"# Changes here are replaced whenever clusters are added or removed.\n"

// writeHomeKubeconfig merges every stored cluster's kubeconfig into
// path, one context per cluster named <vault>/<cluster>. The current
// context is kept when it still exists. With no clusters the file is
// removed (only if this plugin wrote it).
func (s *store) writeHomeKubeconfigLocked() error {
	h := s.home
	if h == nil || h.path == "" {
		return nil
	}
	names := make([]string, 0, len(s.meta))
	for _, c := range s.meta {
		names = append(names, c.Name)
	}
	sort.Strings(names)
	var clusters, users, contexts []map[string]any
	for _, name := range names {
		raw, err := os.ReadFile(s.kubePath(name))
		if err != nil {
			continue
		}
		var doc map[string]any
		if yaml.Unmarshal(raw, &doc) != nil {
			continue
		}
		c, u, ok := oneEntry(doc)
		if !ok {
			continue
		}
		id := name
		if h.vault != "" {
			id = h.vault + "/" + name
		}
		clusters = append(clusters, map[string]any{"name": id, "cluster": c})
		users = append(users, map[string]any{"name": id, "user": u})
		contexts = append(contexts, map[string]any{"name": id, "context": map[string]any{"cluster": id, "user": id}})
	}
	if len(contexts) == 0 {
		if ours(h.path) {
			_ = os.Remove(h.path)
		}
		return nil
	}
	current := contexts[0]["name"].(string)
	if prev := currentContext(h.path); prev != "" {
		for _, c := range contexts {
			if c["name"] == prev {
				current = prev
			}
		}
	}
	out, err := yaml.Marshal(map[string]any{
		"apiVersion":      "v1",
		"kind":            "Config",
		"clusters":        clusters,
		"users":           users,
		"contexts":        contexts,
		"current-context": current,
	})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(h.path), 0o700); err != nil {
		return fmt.Errorf("home kubeconfig: %w", err)
	}
	tmp := h.path + ".tmp"
	if err := os.WriteFile(tmp, append([]byte(homeKubeHeader), out...), 0o600); err != nil {
		return fmt.Errorf("home kubeconfig: %w", err)
	}
	return os.Rename(tmp, h.path)
}

// oneEntry returns the cluster and user of a single-context kubeconfig:
// the current context's, else the first.
func oneEntry(doc map[string]any) (cluster, user any, ok bool) {
	list := func(k string) []any {
		v, _ := doc[k].([]any)
		return v
	}
	byName := func(items []any, name, field string) any {
		for _, it := range items {
			m, _ := it.(map[string]any)
			if m != nil && (name == "" || m["name"] == name) {
				return m[field]
			}
		}
		return nil
	}
	ctxName, _ := doc["current-context"].(string)
	var ctx map[string]any
	if c, _ := byName(list("contexts"), ctxName, "context").(map[string]any); c != nil {
		ctx = c
	} else if c, _ := byName(list("contexts"), "", "context").(map[string]any); c != nil {
		ctx = c
	}
	if ctx == nil {
		return nil, nil, false
	}
	cn, _ := ctx["cluster"].(string)
	un, _ := ctx["user"].(string)
	cluster = byName(list("clusters"), cn, "cluster")
	user = byName(list("users"), un, "user")
	if cluster == nil {
		return nil, nil, false
	}
	if user == nil {
		user = map[string]any{}
	}
	return cluster, user, true
}

func currentContext(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var doc struct {
		Current string `yaml:"current-context"`
	}
	if yaml.Unmarshal(raw, &doc) != nil {
		return ""
	}
	return doc.Current
}

func ours(path string) bool {
	raw, err := os.ReadFile(path)
	return err == nil && len(raw) >= len(homeKubeHeader) && string(raw[:len(homeKubeHeader)]) == homeKubeHeader
}
