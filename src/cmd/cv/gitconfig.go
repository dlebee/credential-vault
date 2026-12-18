package main

// The app keeps its own include lines in the user's global git config: one
// for active.gitconfig while any vault routes git for "all repos", one per
// folder, and one per vault for the vault-github: alias. It only ever adds
// or removes lines whose value is a file under ~/.cv/git; nothing else in
// the user's git config is touched.

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/src/core/vault"
)

type gitLine struct {
	Key   string // include.path or includeIf.gitdir:<folder>/.path
	Value string // a file under ~/.cv/git
}

// gitBin finds git on the Mac; empty when it isn't installed.
func gitBin() string {
	for _, p := range []string{"/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git"} {
		if out, err := exec.Command(p, "--version").Output(); err == nil && len(out) > 0 {
			return p
		}
	}
	return ""
}

func gitGlobal(args ...string) (string, error) {
	g := gitBin()
	if g == "" {
		return "", fmt.Errorf("git isn't installed on this Mac")
	}
	out, err := exec.Command(g, append([]string{"config", "--global"}, args...)...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// wantGitLines is what the global git config should hold for these vaults.
func wantGitLines(list []vault.Status) []gitLine {
	var want []gitLine
	anyGlobal := false
	for _, s := range list {
		if len(gitHostsOf(s)) == 0 {
			continue
		}
		g := s.GitOf()
		if g.Global {
			anyGlobal = true
		}
		want = append(want, gitLine{"include.path", aliasGitPath(s.Name)})
		for _, f := range g.Folders {
			want = append(want, gitLine{"includeIf.gitdir:" + strings.TrimSuffix(f, "/") + "/.path", vaultGitPath(s.Name)})
		}
	}
	if anyGlobal {
		want = append(want, gitLine{"include.path", activeGitPath()})
	}
	sort.Slice(want, func(i, j int) bool { return want[i].Key+want[i].Value < want[j].Key+want[j].Value })
	return want
}

// ourGitLines reads the lines in the global git config that point at our files.
func ourGitLines() ([]gitLine, error) {
	out, err := gitGlobal("--get-regexp", `^include(if\..*)?\.path$`)
	if err != nil && out != "" && !strings.Contains(out, "\n") && !strings.HasPrefix(out, "include") {
		return nil, fmt.Errorf("reading your git config: %s", out)
	}
	var got []gitLine
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if !ok || !strings.HasPrefix(v, gitDir()+"/") {
			continue
		}
		got = append(got, gitLine{k, v})
	}
	return got, nil
}

func sameKey(a, b string) bool {
	// git prints section names in lower case; the subsection (the folder) keeps its case.
	la, lb := strings.ToLower(a), strings.ToLower(b)
	if strings.HasPrefix(la, "includeif.") && strings.HasPrefix(lb, "includeif.") {
		return a[len("includeIf."):] == b[len("includeif."):] || a[len("includeif."):] == b[len("includeIf."):]
	}
	return la == lb
}

func hasLine(lines []gitLine, l gitLine) bool {
	for _, x := range lines {
		if sameKey(x.Key, l.Key) && x.Value == l.Value {
			return true
		}
	}
	return false
}

// syncGitConfig adds missing lines and removes our stale ones. It returns what changed.
func (e *engine) syncGitConfig(list []vault.Status) (added, removed []gitLine, err error) {
	want := wantGitLines(list)
	got, err := ourGitLines()
	if err != nil {
		return nil, nil, err
	}
	for _, l := range want {
		if !hasLine(got, l) {
			if out, err := gitGlobal("--add", l.Key, l.Value); err != nil {
				return added, removed, fmt.Errorf("adding %s to your git config: %s", l.Value, out)
			}
			added = append(added, l)
		}
	}
	for _, l := range got {
		if !hasLine(want, l) {
			if out, err := gitGlobal("--fixed-value", "--unset-all", l.Key, l.Value); err != nil {
				return added, removed, fmt.Errorf("removing %s from your git config: %s", l.Value, out)
			}
			removed = append(removed, l)
		}
	}
	for _, l := range added {
		record(e.log, "vault.git", "", nil, map[string]string{"event": "git config line added", "line": l.Key + " = " + l.Value})
	}
	for _, l := range removed {
		record(e.log, "vault.git", "", nil, map[string]string{"event": "git config line removed", "line": l.Key + " = " + l.Value})
	}
	return added, removed, nil
}

// One line of a plugin's setup check.
type checkItem struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
	Fix    bool   `json:"fix,omitempty"` // "Fix" can repair it
}

// gitCheck looks at everything git on this Mac needs to use the vault.
func (e *engine) gitCheck(name string) []checkItem {
	var items []checkItem
	add := func(n string, ok bool, detail string, fix bool) {
		items = append(items, checkItem{Name: n, OK: ok, Detail: detail, Fix: fix && !ok})
	}
	if gitBin() == "" {
		add("git on this Mac", false, "Install git (xcode-select --install) to use the vault from git.", false)
		return items
	}
	s, ok := statusOf(name)
	if !ok {
		return items
	}
	list, _ := vault.List()
	want := wantGitLines(list)
	got, err := ourGitLines()
	if err != nil {
		add("Your git config", false, err.Error(), false)
		return items
	}
	missing, stale := 0, 0
	for _, l := range want {
		if strings.Contains(l.Value, "/"+name) || l.Value == activeGitPath() {
			if !hasLine(got, l) {
				missing++
			}
		}
	}
	for _, l := range got {
		if !hasLine(want, l) {
			stale++
		}
	}
	add("Your git config includes this vault", missing == 0, fmt.Sprintf("%d line(s) missing", missing), true)
	add("No leftover lines from removed vaults or settings", stale == 0, fmt.Sprintf("%d old line(s) to remove", stale), true)

	e.mu.Lock()
	gs, running := e.git[name]
	_, open := e.vms[name]
	e.mu.Unlock()
	if len(gitHostsOf(s)) > 0 {
		if !running {
			add("Local git route", false, "Not running: Fix restarts it.", true)
		} else {
			c := http.Client{Timeout: 2 * time.Second}
			r, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/", gs.port))
			if err == nil {
				r.Body.Close()
			}
			add("Local git route answers", err == nil, "No answer on its local port: Fix restarts it.", true)
		}
		if s.GitOf().Global {
			b, _ := readFileString(activeGitPath())
			routed := running && strings.Contains(b, fmt.Sprintf("127.0.0.1:%d/", gs.port))
			if open {
				add("Routing is on while unlocked", routed, "The routing file doesn't point at this vault: Fix rewrites it.", true)
			} else {
				add("Routing is off while locked", !routed, "The routing file still points at this vault: Fix empties it.", true)
			}
		}
	}
	return items
}

// gitFix repairs what gitCheck can: config lines, the local route and the routing file.
func (e *engine) gitFix(name string) error {
	list, err := vault.List()
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.syncGit(list)
	e.mu.Unlock()
	_, _, err = e.syncGitConfig(list)
	return err
}

func readFileString(p string) (string, error) {
	b, err := os.ReadFile(p)
	return string(b), err
}

// kubeCheck looks at what kubectl on this Mac needs: the kubeconfig file
// with this vault's contexts, and the vault's local listener.
func (e *engine) kubeCheck(name string) []checkItem {
	var items []checkItem
	add := func(n string, ok bool, detail string, fix bool) {
		items = append(items, checkItem{Name: n, OK: ok, Detail: detail, Fix: fix && !ok})
	}
	e.mu.Lock()
	ks, running := e.kube[name]
	ctxs := append([]string(nil), e.kctx[name]...)
	e.mu.Unlock()
	if !running {
		add("Local Kubernetes listener", false, "Not running: Fix restarts it.", true)
		return items
	}
	b, err := readFileString(KubeconfigPath())
	add("Kubeconfig file on this Mac", err == nil, "Missing: Fix writes it again.", true)
	if err == nil {
		missing := 0
		for _, c := range ctxs {
			if !strings.Contains(b, "cv/"+name+"/"+c) {
				missing++
			}
		}
		add("It lists this vault's clusters", missing == 0, fmt.Sprintf("%d cluster(s) missing: Fix writes it again.", missing), true)
		if len(ctxs) > 0 {
			add("It points at this vault's listener", strings.Contains(b, fmt.Sprintf("127.0.0.1:%d", ks.port)), "Out of date: Fix writes it again.", true)
		}
		vb, verr := readFileString(VaultKubeconfigPath(name))
		vmissing := 0
		for _, c := range ctxs {
			if !strings.Contains(vb, "cv/"+name+"/"+c) {
				vmissing++
			}
		}
		add("This vault's own kubeconfig file", verr == nil && vmissing == 0, "Missing or out of date: Fix writes it again.", true)
	}
	return items
}

func (e *engine) kubeFix() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.syncKube()
	writeKubeconfig(e.kube, e.kctx)
}
