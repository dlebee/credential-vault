package main

// Runtimes (lab e16, decided 2026-12-18): a vault has no base image, so the
// shared files programs need (glibc, Python, bash, CA roots, git) come as
// "runtimes", each a pinned set of Azure Linux 3 RPMs. Users never pick
// them: each plugin declares the runtimes it needs (manifest/plugins.json),
// the engine installs the missing ones first under the plugin's Touch ID,
// and removes a runtime once no plugin left in the vault needs it.
//
// Like plugin files, runtimes are downloaded on the Mac only. The engine
// fetches each RPM, checks its size and the SHA-256 pinned in
// manifest/runtimes.json (made by `go run ./src/cmd/cv-runtimes resolve`),
// and streams it to the vault's admin port ("runtime-install"), which
// checks the SHA-256 again, unpacks and switches the vault's root.

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/src/core/runner"
)

//go:embed manifest/runtimes.json
var runtimesJSON []byte

type rtPackage struct {
	Name   string `json:"name"`
	EVR    string `json:"evr"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type runtimePin struct {
	Name     string      `json:"name"`
	Version  string      `json:"version"`
	Deps     []string    `json:"deps"`
	Packages []rtPackage `json:"packages"`
	Download int64       `json:"download"`
	Post     []string    `json:"post,omitempty"`
}

var runtimePins = mustRuntimes(runtimesJSON)

func mustRuntimes(b []byte) map[string]runtimePin {
	var l []runtimePin
	if err := json.Unmarshal(b, &l); err != nil {
		panic("runtime manifest: " + err.Error())
	}
	m := map[string]runtimePin{}
	for _, r := range l {
		if r.Name == "" || r.Version == "" || len(r.Packages) == 0 {
			panic("runtime manifest: " + r.Name + ": no version or packages")
		}
		for _, p := range r.Packages {
			if err := (artifact{URL: p.URL, SHA256: p.SHA256, Size: p.Size}).valid(); err != nil {
				panic("runtime manifest: " + r.Name + ": " + err.Error())
			}
		}
		m[r.Name] = r
	}
	for _, r := range m {
		for _, d := range r.Deps {
			if _, ok := m[d]; !ok {
				panic("runtime manifest: " + r.Name + " needs unknown runtime " + d)
			}
		}
	}
	return m
}

func (r runtimePin) artifacts() []artifact {
	var out []artifact
	for _, p := range r.Packages {
		out = append(out, artifact{URL: p.URL, SHA256: p.SHA256, Size: p.Size, Kind: "rpm"})
	}
	return out
}

// runtimeOrder returns names and everything they depend on, each after its
// dependencies (the install order). Ties are broken by name.
func runtimeOrder(names []string) ([]string, error) {
	var out []string
	state := map[string]int{} // 1 visiting, 2 done
	var visit func(n string) error
	visit = func(n string) error {
		switch state[n] {
		case 1:
			return fmt.Errorf("runtime %s depends on itself", n)
		case 2:
			return nil
		}
		r, ok := runtimePins[n]
		if !ok {
			return fmt.Errorf("unknown runtime %q", n)
		}
		state[n] = 1
		deps := append([]string{}, r.Deps...)
		sort.Strings(deps)
		for _, d := range deps {
			if err := visit(d); err != nil {
				return err
			}
		}
		state[n] = 2
		out = append(out, n)
		return nil
	}
	sorted := append([]string{}, names...)
	sort.Strings(sorted)
	for _, n := range sorted {
		if err := visit(n); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// neededRuntimes is every runtime the plugins need, in install order.
func neededRuntimes(providers []string) []string {
	var names []string
	for _, id := range providers {
		if p, ok := pinFor(id); ok {
			names = append(names, p.Runtimes...)
		}
	}
	order, _ := runtimeOrder(names) // the manifest is checked at start
	return order
}

// installedRuntime is one runtime on a vault's disk ("runtimes" admin op).
type installedRuntime struct {
	Version string   `json:"version"`
	Deps    []string `json:"deps"`
	UsedBy  []string `json:"usedBy"`
}

func runtimesIn(v runner.Vault) (map[string]installedRuntime, error) {
	out, err := v.Admin("runtimes")
	if err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &raw); err != nil {
		return nil, fmt.Errorf("the vault answered %q", strings.TrimSpace(out))
	}
	m := map[string]installedRuntime{}
	for n, b := range raw {
		if strings.HasPrefix(n, "_") {
			continue // the agent's own notes (mounted roots)
		}
		var r installedRuntime
		json.Unmarshal(b, &r)
		m[n] = r
	}
	return m, nil
}

// runtimesToInstall: the needed runtimes missing from the vault or at
// another version than pinned, in install order.
func runtimesToInstall(need []string, have map[string]installedRuntime) []string {
	var out []string
	for _, n := range need {
		if h, ok := have[n]; !ok || h.Version != runtimePins[n].Version {
			out = append(out, n)
		}
	}
	return out
}

// runtimesToRemove: installed runtimes no plugin needs any more, each
// before the runtimes it depends on (dependents first).
func runtimesToRemove(need []string, have map[string]installedRuntime) []string {
	keep := map[string]bool{}
	for _, n := range need {
		keep[n] = true
	}
	var gone []string
	for n := range have {
		if !keep[n] {
			gone = append(gone, n)
		}
	}
	sort.Strings(gone)
	// Depth from the bottom: a runtime goes after everything that needs it.
	depth := map[string]int{}
	var d func(n string, seen map[string]bool) int
	d = func(n string, seen map[string]bool) int {
		if v, ok := depth[n]; ok {
			return v
		}
		if seen[n] {
			return 0
		}
		seen[n] = true
		best := 0
		for _, dep := range have[n].Deps {
			if x := d(dep, seen) + 1; x > best {
				best = x
			}
		}
		depth[n] = best
		return best
	}
	for _, n := range gone {
		d(n, map[string]bool{})
	}
	sort.SliceStable(gone, func(i, j int) bool { return depth[gone[i]] > depth[gone[j]] })
	return gone
}

func runtimesSize(names []string) int64 {
	var n int64
	for _, x := range names {
		n += runtimePins[x].Download
	}
	return n
}

// installRuntime downloads one runtime's RPMs on the Mac and streams them
// into the running vault. On any failure the vault keeps what it had.
func installRuntime(v runner.Vault, name string) (string, error) {
	r, ok := runtimePins[name]
	if !ok {
		return "", fmt.Errorf("unknown runtime %q", name)
	}
	if err := os.MkdirAll(downloadsDir(), 0o700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(downloadsDir(), "runtime-"+name+"-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	arts := r.artifacts()
	files := make([]string, len(arts))
	errs := make([]error, len(arts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, a := range arts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			files[i], errs[i] = download(ctx, a, dir)
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return "", err
	}
	type pkg struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}
	hdr := struct {
		Name     string   `json:"name"`
		Version  string   `json:"version"`
		Deps     []string `json:"deps"`
		Packages []pkg    `json:"packages"`
		Post     []string `json:"post,omitempty"`
	}{Name: r.Name, Version: r.Version, Deps: r.Deps, Post: r.Post}
	if hdr.Deps == nil {
		hdr.Deps = []string{}
	}
	readers := []io.Reader{}
	for i, a := range arts {
		hdr.Packages = append(hdr.Packages, pkg{Name: path.Base(a.URL), SHA256: a.SHA256, Size: a.Size})
		f, err := os.Open(files[i])
		if err != nil {
			return "", err
		}
		defer f.Close()
		readers = append(readers, f)
	}
	hb, _ := json.Marshal(hdr)
	body := io.MultiReader(append([]io.Reader{bytes.NewReader(append(hb, '\n'))}, readers...)...)
	out, err := v.AdminStream("runtime-install", body, 15*time.Minute)
	if err != nil {
		return "", err
	}
	out = strings.TrimSpace(out)
	if msg, ok := strings.CutPrefix(out, "ok "); ok {
		return msg, nil
	}
	return "", errors.New(strings.TrimPrefix(out, "error "))
}

// installRuntimes installs names in order, auditing each.
func (e *engine) installRuntimes(vaultName string, v runner.Vault, names []string, forPlugin string) error {
	for _, n := range names {
		r := runtimePins[n]
		t0 := time.Now()
		msg, err := installRuntime(v, n)
		d := map[string]string{"event": "runtime install", "runtime": n, "version": r.Version, "for": forPlugin,
			"download": mb(r.Download) + " on the Mac", "files": fmt.Sprintf("%d RPMs, each SHA-256 checked", len(r.Packages)),
			"took": time.Since(t0).Round(time.Millisecond).String()}
		if msg != "" {
			d["result"] = msg
		}
		record(e.log, "vault.plugin", vaultName, err, d)
		if err != nil {
			return fmt.Errorf("runtime %s: %w", n, err)
		}
	}
	return nil
}

// removeUnusedRuntimes removes the runtimes no plugin in providers needs.
func (e *engine) removeUnusedRuntimes(vaultName string, v runner.Vault, providers []string) ([]string, error) {
	have, err := runtimesIn(v)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, n := range runtimesToRemove(neededRuntimes(providers), have) {
		out, err := v.Admin("runtime-remove\n" + n)
		out = strings.TrimSpace(out)
		if err == nil && !strings.HasPrefix(out, "ok") {
			err = errors.New(strings.TrimPrefix(out, "error "))
		}
		record(e.log, "vault.plugin", vaultName, err, map[string]string{"event": "runtime remove", "runtime": n,
			"reason": "no plugin in the vault needs it"})
		if err != nil {
			return removed, fmt.Errorf("runtime %s: %w", n, err)
		}
		removed = append(removed, n)
	}
	return removed, nil
}
