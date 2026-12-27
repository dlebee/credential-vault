package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dlebee/credential-vault/spec/wire"
)

// After the host has asked about, or installed, every tool and runtime
// layer its plugins need, it sends the whole list ("expect"). The tools
// and runtimes folders are on the vault's disk, where every daemon can
// write, so what the host did not ask about was never read again: a layer
// folder a daemon made would be stacked into the root, and a file dropped
// into the tools folder would be found first on every daemon's PATH. With
// the list the agent keeps what the host named and this start of the
// vault checked, removes everything else from both folders, and only then
// builds the root tools and daemons run in.

// expectedLayer is one runtime layer the host's plugins need.
type expectedLayer struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// expectReply follows "ok" on an "expect".
type expectReply struct {
	// Removed is how many entries were taken out of the tools and
	// runtimes folders: not on the list, or on it and not checked.
	Removed int `json:"removed"`
}

// maxExpected bounds the list one "expect" may carry.
const maxExpected = 1024

// validVersion is the rule for a runtime layer's version: what a package
// version is made of and nothing a path or a mount option reads as its
// own (no slash, colon, comma or space, no ".." and no leading dot).
func validVersion(s string) bool {
	if len(s) < 1 || len(s) > 63 || s[0] == '.' || s[0] == '-' || strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == '+' || c == '~' {
			continue
		}
		return false
	}
	return true
}

func parseExpect(fields map[string]json.RawMessage) (adminRequest, error) {
	bad := &wire.ReplyError{Reason: "invalid list"}
	req := adminRequest{Op: "expect"}
	if raw, ok := fields["tools"]; ok {
		if err := json.Unmarshal(raw, &req.Tools); err != nil {
			return adminRequest{}, bad
		}
	}
	if raw, ok := fields["runtimes"]; ok {
		if err := json.Unmarshal(raw, &req.Layers); err != nil {
			return adminRequest{}, bad
		}
	}
	if len(req.Tools) > maxExpected || len(req.Layers) > maxExpected {
		return adminRequest{}, bad
	}
	for _, name := range req.Tools {
		if !validToolName(name) {
			return adminRequest{}, bad
		}
	}
	seen := map[string]bool{}
	for _, l := range req.Layers {
		if !validToolName(l.Name) || !validVersion(l.Version) || seen[l.Name] {
			return adminRequest{}, bad
		}
		seen[l.Name] = true
	}
	return req, nil
}

// expect keeps the listed tools and layers that were checked since the
// agent started, removes every other entry of the tools and runtimes
// folders, and builds the root from what is left.
func (a *Agent) expect(req adminRequest) (expectReply, error) {
	a.toolMu.Lock()
	defer a.toolMu.Unlock()
	var reply expectReply
	n, err := a.pruneRuntimes(req.Layers)
	reply.Removed += n
	if err != nil {
		return reply, err
	}
	n, err = a.pruneTools(req.Tools)
	reply.Removed += n
	if err != nil {
		return reply, err
	}
	a.listed = true
	return reply, a.rebuildRoot()
}

// removeEntry removes one entry of a folder and counts it.
func removeEntry(path string, n *int) error {
	if err := os.RemoveAll(path); err != nil {
		return err
	}
	*n++
	return nil
}

// pruneRuntimes leaves, in the runtimes folder, one folder per listed
// layer that was checked, holding that version, its manifest and a
// "current" link to it. toolMu is held.
func (a *Agent) pruneRuntimes(layers []expectedLayer) (int, error) {
	removed := 0
	if a.runtimes == "" {
		return 0, nil
	}
	want := map[string]string{}
	for _, l := range layers {
		if a.checked[a.runtimeRecord(l.Name, l.Version).key] != "" {
			want[l.Name] = l.Version
		}
	}
	for key := range a.checked {
		if rest, ok := strings.CutPrefix(key, "runtime/"); ok {
			name, version, _ := strings.Cut(rest, "/")
			if want[name] != version {
				delete(a.checked, key)
			}
		}
	}
	ents, err := os.ReadDir(a.runtimes)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	for _, e := range ents {
		dir := filepath.Join(a.runtimes, e.Name())
		version, ok := want[e.Name()]
		if info, err := os.Lstat(dir); !ok || err != nil || !info.IsDir() {
			if err := removeEntry(dir, &removed); err != nil {
				return removed, err
			}
			continue
		}
		inside, err := os.ReadDir(dir)
		if err != nil {
			return removed, err
		}
		for _, f := range inside {
			switch f.Name() {
			case version, version + ".manifest", "current":
			default:
				if err := removeEntry(filepath.Join(dir, f.Name()), &removed); err != nil {
					return removed, err
				}
			}
		}
		cur := filepath.Join(dir, "current")
		if to, err := os.Readlink(cur); err != nil || to != version {
			if err := os.RemoveAll(cur); err != nil {
				return removed, err
			}
			if err := os.Symlink(version, cur); err != nil {
				return removed, err
			}
		}
	}
	return removed, nil
}

// pruneTools leaves, in the tools folder, the files of each listed tool
// that was checked and their records. toolMu is held.
func (a *Agent) pruneTools(tools []string) (int, error) {
	removed := 0
	if a.tools == "" {
		return 0, nil
	}
	keep := map[string]bool{".have": true}
	records := map[string]bool{}
	for _, name := range tools {
		rec := a.toolRecord(name)
		if a.checked[rec.key] == "" {
			continue
		}
		for _, root := range rec.roots {
			keep[root] = true
		}
		records[name] = true
		records[name+".manifest"] = true
	}
	for key := range a.checked {
		if name, ok := strings.CutPrefix(key, "tool/"); ok && !records[name] {
			delete(a.checked, key)
		}
	}
	ents, err := os.ReadDir(a.tools)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	for _, e := range ents {
		if keep[e.Name()] {
			continue
		}
		if err := removeEntry(filepath.Join(a.tools, e.Name()), &removed); err != nil {
			return removed, err
		}
	}
	have := a.haveDir()
	info, err := os.Lstat(have)
	if os.IsNotExist(err) {
		return removed, nil
	}
	if err != nil {
		return removed, err
	}
	if !info.IsDir() {
		return removed, removeEntry(have, &removed)
	}
	marks, err := os.ReadDir(have)
	if err != nil {
		return removed, err
	}
	for _, m := range marks {
		if !records[m.Name()] {
			if err := removeEntry(filepath.Join(have, m.Name()), &removed); err != nil {
				return removed, err
			}
		}
	}
	return removed, nil
}

// checkedLayers lists the runtime layers the root is built from: the ones
// read and found unchanged (or installed) since the agent started, whose
// folder's "current" link names that version. Nothing is taken from a
// listing of the runtimes folder. Sorted by name. toolMu is held.
func (a *Agent) checkedLayers() []expectedLayer {
	var out []expectedLayer
	for key := range a.checked {
		rest, ok := strings.CutPrefix(key, "runtime/")
		if !ok {
			continue
		}
		name, version, _ := strings.Cut(rest, "/")
		if !validToolName(name) || !validVersion(version) {
			continue
		}
		if cur, err := os.Readlink(filepath.Join(a.runtimes, name, "current")); err != nil || cur != version {
			continue
		}
		out = append(out, expectedLayer{Name: name, Version: version})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
