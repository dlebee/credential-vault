//go:build linux

package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

var (
	rootMu   sync.Mutex
	rootGen  int
	rootPath string
)

// rebuildRoot builds the root tools and daemons run in. toolMu is held.
func (a *Agent) rebuildRoot() error {
	if a.runtimes == "" {
		return nil
	}
	rootMu.Lock()
	defer rootMu.Unlock()
	_ = os.MkdirAll("/cvroot", 0o755)
	_ = os.MkdirAll("/cvrw", 0o755)
	_ = os.MkdirAll("/run/cv", 0o755)
	_ = os.MkdirAll("/run/cvskel", 0o755)
	writeSkel()
	rootGen++
	gen := rootGen
	root := fmt.Sprintf("/cvroot/%d", gen)
	rw := fmt.Sprintf("/cvrw/%d", gen)
	_ = os.MkdirAll(root, 0o755)
	_ = os.MkdirAll(rw+"/upper", 0o755)
	_ = os.MkdirAll(rw+"/work", 0o755)
	lower := []string{"/run/cvskel"}
	for _, layer := range a.runtimeLayers() {
		lower = append(lower, layer)
	}
	opts := "lowerdir=" + strings.Join(lower, ":") + ",upperdir=" + rw + "/upper,workdir=" + rw + "/work"
	if err := unix.Mount("overlay", root, "overlay", 0, opts); err != nil {
		return fmt.Errorf("overlay: %w", err)
	}
	for _, m := range []string{"/dev", "/proc", "/sys", "/tmp", "/root", "/run/cv"} {
		_ = os.MkdirAll(root+m, 0o755)
		if err := unix.Mount(m, root+m, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return fmt.Errorf("bind %s: %w", m, err)
		}
	}
	if a.tools != "" {
		_ = os.MkdirAll(root+"/root/.cv/tools", 0o755)
		if err := unix.Mount(a.tools, root+"/root/.cv/tools", "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind tools: %w", err)
		}
	}
	rootPath = root
	_ = os.Remove("/run/cv/root.new")
	if os.Symlink(root, "/run/cv/root.new") == nil {
		_ = os.Rename("/run/cv/root.new", "/run/cv/root")
	}
	return nil
}

func writeSkel() {
	for _, d := range []string{"dev", "proc", "sys", "tmp", "root", "run/cv", "etc", "usr/bin", "var/tmp"} {
		_ = os.MkdirAll(filepath.Join("/run/cvskel", d), 0o755)
	}
	files := map[string]string{
		"etc/passwd":        "root:x:0:0:root:/root:/bin/bash\n",
		"etc/group":         "root:x:0:\n",
		"etc/hosts":         "127.0.0.1 localhost\n::1 localhost\n",
		"etc/nsswitch.conf": "passwd: files\ngroup: files\nhosts: files\n",
		"etc/hostname":      "vault\n",
		"etc/os-release":    "NAME=\"credential-vault\"\nID=azurelinux\nVERSION_ID=\"3.0\"\nPRETTY_NAME=\"credential-vault (Azure Linux 3.0 runtimes)\"\n",
	}
	for p, c := range files {
		_ = os.WriteFile(filepath.Join("/run/cvskel", p), []byte(c), 0o644)
	}
}

type rtInfo struct {
	Name, Path string
	Deps       []string
}

// runtimeLayers is the root folders of the layers the root is built from,
// top first: only layers that were checked since the agent started
// (checkedLayers), never whatever the runtimes folder holds. toolMu is
// held.
func (a *Agent) runtimeLayers() []string {
	if a.runtimes == "" {
		return nil
	}
	rts := map[string]rtInfo{}
	for _, l := range a.checkedLayers() {
		info := rtInfo{Name: l.Name, Path: filepath.Join(a.runtimes, l.Name, l.Version, "root")}
		// The path goes into the overlay's option string, where a colon
		// or a comma would start another folder or another option.
		if strings.ContainsAny(info.Path, ":,") {
			continue
		}
		if raw, err := os.ReadFile(filepath.Join(a.runtimes, l.Name, l.Version, "runtime.json")); err == nil {
			var meta runtimeMeta
			if json.Unmarshal(raw, &meta) == nil {
				info.Deps = meta.Deps
			}
		}
		rts[l.Name] = info
	}
	var layers []string
	for _, r := range layerOrder(rts) {
		layers = append(layers, r.Path)
	}
	return layers
}

// layerOrder puts dependents above their dependencies. Overlay's first
// lowerdir is the top one. Ties are by name.
func layerOrder(rts map[string]rtInfo) []rtInfo {
	var names []string
	for n := range rts {
		names = append(names, n)
	}
	sort.Strings(names)
	seen := map[string]bool{}
	var order []rtInfo
	var visit func(n string)
	visit = func(n string) {
		if seen[n] {
			return
		}
		seen[n] = true
		for _, d := range rts[n].Deps {
			if _, ok := rts[d]; ok {
				visit(d)
			}
		}
		order = append(order, rts[n])
	}
	for _, n := range names {
		visit(n)
	}
	for i, j := 0, len(order)-1; i < j; i, j = i+1, j-1 {
		order[i], order[j] = order[j], order[i]
	}
	return order
}

// CurrentRoot is the assembled tool root daemons and tools run in, or ""
// before the first runtime or tool is in place.
func CurrentRoot() string { return currentRoot() }

func currentRoot() string {
	rootMu.Lock()
	defer rootMu.Unlock()
	return rootPath
}
