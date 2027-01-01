package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/dlebee/credential-vault/core/exports"
)

// The shared kubeconfig is written by the app, never by plugin.wasm: a
// plugin runs in one vault, and the file has every vault's contexts. The app
// reads each vault's own file, checks it as when it was exported, and writes
// the entries out again from what it read. The merge of an installed
// Kubernetes plugin is not called.
//
// A vault's file names only that vault's port and certificates, and its
// clusters, contexts and users are all called <vault>/<name>. A vault name
// has no slash, so no entry of one vault can carry the name of another's.
// Within one file a name is used once. A file that breaks this is refused
// when it is exported; one that is on disk all the same is left out of the
// shared file, and the other vaults' entries stay.

// kubeMarker starts the first line of a vault's file, which the plugin
// writes: open, or locked or off when the shared file leaves the vault out.
const kubeMarker = "# cv-shared:"

// kubeShared reports whether a vault's file belongs in the shared one. A
// file without the marker does.
func kubeShared(body []byte) bool { return kubeMark(body) == "open" }

// kubeMark is what a vault's file says: open, locked or off.
func kubeMark(body []byte) string {
	first, _, _ := bytes.Cut(body, []byte("\n"))
	state, ok := strings.CutPrefix(strings.TrimSpace(string(first)), kubeMarker)
	if !ok {
		return "open"
	}
	return strings.TrimSpace(state)
}

// kubeMerger rebuilds the shared kubeconfig from the vaults' files, and
// checks it like any other kubeconfig that is exported.
func (e *Engine) kubeMerger(vault, plugin string) exports.MergerFunc {
	return func(name string, files map[string][]byte) ([]byte, error) {
		out := e.renderSharedKube(plugin, files)
		if err := e.filterKubeconfig("", plugin, nil, name, out); err != nil {
			e.auditExportRefuse(vault, plugin, name, len(out), err)
			return nil, err
		}
		return out, nil
	}
}

// renderSharedKube writes the shared kubeconfig: the vaults by name, without
// those that are locked or that the person left out.
func (e *Engine) renderSharedKube(plugin string, files map[string][]byte) []byte {
	vaults := make([]string, 0, len(files))
	for v := range files {
		if kubeShared(files[v]) {
			vaults = append(vaults, v)
		}
	}
	slices.Sort(vaults)
	return e.renderKube(plugin, vaults, files)
}

// renderKube writes one kubeconfig with what the vaults' own files have, each
// with its entries in the order of its file. The current context is that of
// the first vault that sets one.
func (e *Engine) renderKube(plugin string, vaults []string, files map[string][]byte) []byte {
	var clusters, contexts, users strings.Builder
	current := ""
	for _, v := range vaults {
		root, err := e.checkKubeconfig(v, plugin, files[v])
		if err != nil {
			e.appendLog(LogLine{Vault: v, Plugin: plugin, Level: "error", Message: "left out of the kubeconfig: " + err.Error()})
			continue
		}
		renderKubeList(&clusters, root, "clusters", "cluster", kubeClusterKeys)
		renderKubeList(&contexts, root, "contexts", "context", kubeContextKeys)
		renderKubeList(&users, root, "users", "user", kubeUserKeys)
		if s, ok := root["current-context"].(string); ok && current == "" {
			current = kubeScalar(s)
		}
	}
	out := "apiVersion: v1\nkind: Config\nclusters:\n" + clusters.String() +
		"contexts:\n" + contexts.String() + "users:\n" + users.String()
	if current != "" {
		out += "current-context: " + current + "\n"
	}
	return []byte(out)
}

// renderKubeList writes the entries of one list of a checked kubeconfig,
// with keys in their fixed order.
func renderKubeList(b *strings.Builder, root map[string]any, list, inner string, keys []string) {
	entries, _ := asList(root[list], list)
	for _, it := range entries {
		entry, _ := asMap(it, list)
		m, _ := asMap(entry[inner], inner)
		name, _ := entry["name"].(string)
		b.WriteString("- name: " + kubeScalar(name) + "\n  " + inner + ":\n")
		for _, key := range keys {
			if v, ok := m[key].(string); ok {
				b.WriteString("    " + key + ": " + kubeScalar(v) + "\n")
			}
		}
	}
}

// kubeScalar writes s as the Kubernetes plugin does: plain, or in double
// quotes when it has a character that means something in YAML. What would
// not be read back as s that way is written as a JSON string.
func kubeScalar(s string) string {
	out := s
	if s == "" || strings.ContainsAny(s, ":#{}[]&*?|>!%@`'\"\n ") {
		out = `"` + s + `"`
	}
	var back map[string]any
	if err := yaml.Unmarshal([]byte("k: "+out+"\n"), &back); err == nil && len(back) == 1 && back["k"] == s {
		return out
	}
	quoted, _ := json.Marshal(s)
	return string(quoted)
}

// checkKubeNames refuses a vault's own kubeconfig when a name in it is not
// <vault>/<name>, or is used twice in its list.
func checkKubeNames(root map[string]any, vault string) error {
	ours := func(v any) bool {
		s, ok := v.(string)
		return ok && len(s) > len(vault)+1 && strings.HasPrefix(s, vault+"/")
	}
	for _, list := range []string{"clusters", "contexts", "users"} {
		entries, err := asList(root[list], list)
		if err != nil {
			return err
		}
		seen := map[any]bool{}
		for i, it := range entries {
			entry, err := asMap(it, list)
			if err != nil {
				return err
			}
			name := entry["name"]
			if !ours(name) {
				return fmt.Errorf("%s[%d]: name %v is refused: vault %s names its own %s %s/…", list, i, name, vault, list, vault)
			}
			if seen[name] {
				return fmt.Errorf("%s[%d]: name %v is there twice", list, i, name)
			}
			seen[name] = true
			if list != "contexts" {
				continue
			}
			context, err := asMap(entry["context"], list)
			if err != nil {
				return err
			}
			for _, key := range kubeContextKeys {
				if !ours(context[key]) {
					return fmt.Errorf("contexts[%d]: %s %v is refused: it is not vault %s's", i, key, context[key], vault)
				}
			}
		}
	}
	if cur := root["current-context"]; cur != nil && cur != "" && !ours(cur) {
		return fmt.Errorf("current-context %v is refused: it is not vault %s's", cur, vault)
	}
	return nil
}
