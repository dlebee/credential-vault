package exports

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/spec/manifest"
)

const wasmDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const secretBody = "SECRET-TOKEN-9f3c2a"

func TestOpen(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	real := filepath.Join(parent, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(parent, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(parent, "fresh")

	tests := []struct {
		name    string
		root    string
		wantErr error
	}{
		{name: "creates a directory", root: fresh},
		{name: "existing directory", root: real},
		{name: "empty", root: "  ", wantErr: errors.New("empty")},
		{name: "symlink", root: link, wantErr: ErrSymlink},
		{name: "file", root: file, wantErr: errors.New("not a directory")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := Open(tt.root)
			if tt.wantErr != nil {
				if err == nil {
					t.Fatal("expected an error")
				}
				if tt.wantErr == ErrSymlink && !errors.Is(err, ErrSymlink) {
					t.Fatal(err)
				}
				if _, statErr := os.Lstat(filepath.Join(real, "escaped")); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatal("symlink root was written through")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if s.root != filepath.Clean(tt.root) {
				t.Fatalf("root %s", s.root)
			}
			assertDir(t, s.root, 0o700)
		})
	}
}

func TestExpansion(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	addLog(t, s, "prod")
	addLog(t, s, "dev")

	kubePath := filepath.Join("..", "..", "docs", "rewrite", "samples", "manifests", "kubernetes.cvplugin.yaml")
	kubeBytes, err := os.ReadFile(kubePath)
	if err != nil {
		t.Fatal(err)
	}
	kube, err := manifest.Parse(kubeBytes)
	if err != nil {
		t.Fatal(err)
	}
	gitPath := filepath.Join("..", "..", "docs", "rewrite", "samples", "manifests", "git.cvplugin.yaml")
	gitBytes, err := os.ReadFile(gitPath)
	if err != nil {
		t.Fatal(err)
	}
	git, err := manifest.Parse(gitBytes)
	if err != nil {
		t.Fatal(err)
	}

	merge := MergerFunc(func(name string, files map[string][]byte) ([]byte, error) {
		return []byte("shared:" + string(files["prod"])), nil
	})
	vaults := []Vault{{Name: "prod"}}
	if err := s.Put(kube, "prod", "kube/prod.config", []byte("prod-kube"), vaults, merge); err != nil {
		t.Fatal(err)
	}
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "prod.config"), []byte("prod-kube"))
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "config"), []byte("shared:prod-kube"))
	assertDir(t, filepath.Join(s.root, "kubernetes"), 0o700)
	assertDir(t, filepath.Join(s.root, "kubernetes", "kube"), 0o700)

	if err := s.Put(git, "prod", "prod.gitconfig", []byte("prod-git"), vaults, merge); err != nil {
		t.Fatal(err)
	}
	assertFile(t, filepath.Join(s.root, "git", "prod.gitconfig"), []byte("prod-git"))
	assertFile(t, filepath.Join(s.root, "git", "config"), []byte("shared:prod-git"))

	labeled := testManifest(t, "labels", `
variables:
  label:
    description: Label
    type: text
    custom: true
    pattern: "^[a-z]+$"
exports:
  - "cfg/{{vault}}-{{plugin}}-{{label}}.txt"
`)
	vars := map[string][]string{"label": {"ab"}}
	if err := s.Put(labeled, "prod", "cfg/prod-labels-ab.txt", []byte("labeled"), []Vault{{Name: "prod", Vars: vars}}, nil); err != nil {
		t.Fatal(err)
	}
	assertFile(t, filepath.Join(s.root, "labels", "cfg", "prod-labels-ab.txt"), []byte("labeled"))

	// A name expanded for a different vault is not this vault's export.
	if err := s.Put(labeled, "prod", "cfg/dev-labels-ab.txt", []byte("nope"), []Vault{{Name: "prod", Vars: vars}}, nil); !errors.Is(err, ErrUndeclared) {
		t.Fatalf("other vault name: %v", err)
	}
}

func TestRefuse(t *testing.T) {
	t.Parallel()
	m := kubeManifest(t)
	vaults := []Vault{{Name: "prod"}}

	tests := []struct {
		name    string
		export  string
		want    error
		outside string
	}{
		{name: "dotdot", export: "../cv-export-escape", want: ErrTraversal, outside: "cv-export-escape"},
		{name: "nested dotdot", export: "kube/../../cv-export-escape", want: ErrTraversal, outside: "cv-export-escape"},
		{name: "absolute", export: "/etc/passwd", want: ErrTraversal},
		{name: "tilde", export: "~/x", want: ErrTraversal},
		{name: "backslash", export: `kube\prod.config`, want: ErrTraversal},
		{name: "empty", export: "", want: ErrTraversal},
		{name: "dot segment", export: "kube/./prod.config", want: ErrTraversal},
		{name: "empty segment", export: "kube//prod.config", want: ErrTraversal},
		{name: "whitespace", export: "kube/prod.config ", want: ErrTraversal},
		{name: "undeclared", export: "kube/evil.config", want: ErrUndeclared},
		{name: "other vault", export: "kube/dev.config", want: ErrUndeclared},
		{name: "shared", export: "kube/config", want: ErrShared},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newStore(t)
			logDir := addLog(t, s, "prod")
			spy := &spyMerge{}
			err := s.Put(m, "prod", tt.export, []byte(secretBody), vaults, spy)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if spy.n() != 0 {
				t.Fatalf("merger calls %d", spy.n())
			}
			assertAbsent(t, filepath.Join(s.root, "kubernetes", "kube", "prod.config"))
			assertAbsent(t, filepath.Join(s.root, "kubernetes", "kube", "config"))
			if tt.outside != "" {
				assertAbsent(t, filepath.Join(filepath.Dir(s.root), tt.outside))
			}
			rows := entries(t, logDir)
			if len(rows) != 1 || rows[0].Kind != KindRefuse {
				t.Fatalf("audit %#v", rows)
			}
			if rows[0].Fields[FieldName] == "" && tt.export != "" {
				t.Fatalf("audit name %#v", rows[0].Fields)
			}
			assertAuditClean(t, logDir.dir, rows)
		})
	}
}

func TestSymlink(t *testing.T) {
	t.Parallel()
	m := kubeManifest(t)
	vaults := []Vault{{Name: "prod"}}

	tests := []struct {
		name  string
		plant func(t *testing.T, root, outside string)
	}{
		{
			name: "plugin directory",
			plant: func(t *testing.T, root, outside string) {
				t.Helper()
				if err := os.Symlink(outside, filepath.Join(root, "kubernetes")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "intermediate directory",
			plant: func(t *testing.T, root, outside string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Join(root, "kubernetes"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, filepath.Join(root, "kubernetes", "kube")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "leaf file",
			plant: func(t *testing.T, root, outside string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Join(root, "kubernetes", "kube"), 0o700); err != nil {
					t.Fatal(err)
				}
				sentinel := filepath.Join(outside, "sentinel")
				if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(sentinel, filepath.Join(root, "kubernetes", "kube", "prod.config")); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newStore(t)
			addLog(t, s, "prod")
			outside := t.TempDir()
			sentinel := filepath.Join(outside, "sentinel")
			if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			tt.plant(t, s.root, outside)
			spy := &spyMerge{}
			err := s.Put(m, "prod", "kube/prod.config", []byte(secretBody), vaults, spy)
			if !errors.Is(err, ErrSymlink) {
				t.Fatalf("got %v", err)
			}
			if spy.n() != 0 {
				t.Fatalf("merger calls %d", spy.n())
			}
			got, err := os.ReadFile(sentinel)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != "keep" {
				t.Fatalf("sentinel = %q", got)
			}
			assertAbsent(t, filepath.Join(outside, "prod.config"))
			assertAbsent(t, filepath.Join(outside, "kube", "prod.config"))
		})
	}
}

func TestMergeAndSize(t *testing.T) {
	t.Parallel()
	m := kubeManifest(t)
	s := newStore(t)
	prodLog := addLog(t, s, "prod")
	devLog := addLog(t, s, "dev")
	spy := &spyMerge{fn: func(name string, files map[string][]byte) ([]byte, error) {
		out := []byte(joined(files))
		// The store must write its own copy. Mutating the map must not
		// change the per-vault file.
		for _, body := range files {
			if len(body) > 0 {
				body[0] = 'X'
			}
		}
		return out, nil
	}}
	prod := []Vault{{Name: "prod"}}
	both := []Vault{{Name: "dev"}, {Name: "prod"}}

	if err := s.Put(m, "prod", "kube/prod.config", []byte("aaa"), prod, spy); err != nil {
		t.Fatal(err)
	}
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "prod.config"), []byte("aaa"))
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "config"), []byte("prod=aaa\n"))
	if spy.n() != 1 || spy.lastName() != "kube/config" {
		t.Fatalf("calls %+v", spy.snapshot())
	}
	if got := spy.snapshot()[0].files["prod"]; got != "aaa" {
		t.Fatalf("merge saw %q", got)
	}

	if err := s.Put(m, "dev", "kube/dev.config", []byte(""), both, spy); err != nil {
		t.Fatal(err)
	}
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "dev.config"), nil)
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "config"), []byte("dev=\nprod=aaa\n"))
	devRows := entries(t, devLog)
	assertHas(t, devRows, KindWrite, "kube/dev.config", "0")
	assertHas(t, devRows, KindWrite, "kube/config", strconv.Itoa(len("dev=\nprod=aaa\n")))
	assertAuditClean(t, devLog.dir, devRows)

	// A failed merge leaves the previous files in place.
	spy.fail = errors.New("boom")
	if err := s.Put(m, "prod", "kube/prod.config", []byte("zzz"), both, spy); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("merge error: %v", err)
	}
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "prod.config"), []byte("aaa"))
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "config"), []byte("dev=\nprod=aaa\n"))
	spy.fail = nil

	// Shared names are not written by the plugin.
	if err := s.Put(m, "prod", "kube/config", []byte("nope"), both, spy); !errors.Is(err, ErrShared) {
		t.Fatal(err)
	}

	// No auditor, no write.
	bare := newStore(t)
	if err := bare.Put(m, "prod", "kube/prod.config", []byte("aaa"), prod, spy); !errors.Is(err, ErrNoAuditor) {
		t.Fatal(err)
	}
	assertAbsent(t, filepath.Join(bare.root, "kubernetes", "kube", "prod.config"))

	if err := s.Put(m, "prod", "kube/prod.config", bytes.Repeat([]byte("a"), int(MaxFileBytes)+1), both, spy); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "prod.config"), []byte("aaa"))

	spy.big = true
	if err := s.Put(m, "prod", "kube/prod.config", []byte("bbb"), both, spy); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	spy.big = false
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "prod.config"), []byte("aaa"))

	exact := bytes.Repeat([]byte("e"), int(MaxFileBytes))
	spy.fn = func(name string, files map[string][]byte) ([]byte, error) {
		return []byte("ok"), nil
	}
	if err := s.Put(m, "prod", "kube/prod.config", exact, both, spy); err != nil {
		t.Fatal(err)
	}
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "prod.config"), exact)

	prodRows := entries(t, prodLog)
	assertAuditClean(t, prodLog.dir, prodRows)
	for _, row := range prodRows {
		if row.Kind != KindWrite && row.Kind != KindRefuse {
			t.Fatalf("kind %s", row.Kind)
		}
		if _, ok := row.Fields[FieldSize]; !ok {
			t.Fatalf("fields %#v", row.Fields)
		}
		if row.Kind == KindWrite {
			if len(row.Fields) != 2 {
				t.Fatalf("write fields %#v", row.Fields)
			}
		}
	}

	// Two shared names are each merged from the one per-vault file.
	two := testManifest(t, "kubernetes", `
exports:
  - kube/config
  - extra/config
  - kube/{{vault}}.config
`)
	s2 := newStore(t)
	addLog(t, s2, "prod")
	spy2 := &spyMerge{fn: func(name string, files map[string][]byte) ([]byte, error) {
		return append([]byte(name+":"), []byte(joined(files))...), nil
	}}
	if err := s2.Put(two, "prod", "kube/prod.config", []byte("p"), prod, spy2); err != nil {
		t.Fatal(err)
	}
	assertFile(t, filepath.Join(s2.root, "kubernetes", "extra", "config"), []byte("extra/config:prod=p\n"))
	assertFile(t, filepath.Join(s2.root, "kubernetes", "kube", "config"), []byte("kube/config:prod=p\n"))
	if spy2.n() != 2 {
		t.Fatalf("calls %d", spy2.n())
	}

	ambiguous := testManifest(t, "kubernetes", `
exports:
  - kube/config
  - kube/{{vault}}.config
  - other/{{vault}}.txt
`)
	if err := s2.Put(ambiguous, "prod", "kube/prod.config", []byte("p"), prod, spy2); !errors.Is(err, ErrAmbiguous) {
		t.Fatal(err)
	}

	fan := testManifest(t, "fan", `
variables:
  label:
    description: Label
    type: text
    list: true
    custom: true
exports:
  - all.txt
  - "h/{{vault}}/{{label}}.txt"
`)
	addLog(t, s2, "lab")
	fanVaults := []Vault{{Name: "lab", Vars: map[string][]string{"label": {"a", "b"}}}}
	if err := s2.Put(fan, "lab", "h/lab/a.txt", []byte("a"), fanVaults, spy2); !errors.Is(err, ErrFanOut) {
		t.Fatal(err)
	}
	assertAbsent(t, filepath.Join(s2.root, "fan", "h", "lab", "a.txt"))

	plain := testManifest(t, "plain", `
exports:
  - "a/{{vault}}.txt"
  - "b/{{vault}}.txt"
`)
	if err := s2.Put(plain, "prod", "a/prod.txt", []byte("A"), prod, nil); err != nil {
		t.Fatal(err)
	}
	if err := s2.Put(plain, "prod", "b/prod.txt", []byte("B"), prod, nil); err != nil {
		t.Fatal(err)
	}
	assertFile(t, filepath.Join(s2.root, "plain", "a", "prod.txt"), []byte("A"))
	assertFile(t, filepath.Join(s2.root, "plain", "b", "prod.txt"), []byte("B"))

	if err := s.Put(m, "missing", "kube/missing.config", []byte("z"), prod, spy); err == nil {
		t.Fatal("vault missing from the list was accepted")
	}
}

func TestRemoval(t *testing.T) {
	t.Parallel()
	m := kubeManifest(t)
	other := testManifest(t, "git", `
exports:
  - git/config
  - git/{{vault}}.gitconfig
`)
	s := newStore(t)
	prodLog := addLog(t, s, "prod")
	devLog := addLog(t, s, "dev")
	spy := &spyMerge{fn: func(name string, files map[string][]byte) ([]byte, error) {
		return []byte(joined(files)), nil
	}}
	both := []Vault{{Name: "dev"}, {Name: "prod"}}
	if err := s.Put(m, "prod", "kube/prod.config", []byte("P"), both, spy); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(m, "dev", "kube/dev.config", []byte("D"), both, spy); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(other, "prod", "git/prod.gitconfig", []byte("G"), []Vault{{Name: "prod"}}, spy); err != nil {
		t.Fatal(err)
	}
	before := spy.n()

	// Locking is not an operation. Both vaults' files are still there.
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "prod.config"), []byte("P"))
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "dev.config"), []byte("D"))

	if err := s.RemoveVault(m, Vault{Name: "prod"}, []Vault{{Name: "dev"}}, spy); err != nil {
		t.Fatal(err)
	}
	assertAbsent(t, filepath.Join(s.root, "kubernetes", "kube", "prod.config"))
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "dev.config"), []byte("D"))
	assertFile(t, filepath.Join(s.root, "kubernetes", "kube", "config"), []byte("dev=D\n"))
	if spy.n() != before+1 {
		t.Fatalf("merge calls %d, before %d", spy.n(), before)
	}
	last := spy.snapshot()
	got := last[len(last)-1]
	if got.name != "kube/config" || len(got.files) != 1 || got.files["dev"] != "D" {
		t.Fatalf("rebuild %+v", got)
	}
	assertFile(t, filepath.Join(s.root, "git", "git", "prod.gitconfig"), []byte("G"))

	prodRows := entries(t, prodLog)
	assertHas(t, prodRows, KindRemove, "kube/prod.config", "1")
	assertHas(t, prodRows, KindWrite, "kube/config", "6")
	assertAuditClean(t, prodLog.dir, prodRows)

	calls := spy.n()
	if err := s.RemoveVault(m, Vault{Name: "dev"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	assertAbsent(t, filepath.Join(s.root, "kubernetes", "kube", "dev.config"))
	assertAbsent(t, filepath.Join(s.root, "kubernetes", "kube", "config"))
	if spy.n() != calls {
		t.Fatal("merge called with no vaults left")
	}
	if err := s.RemoveVault(m, Vault{Name: "dev"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	devRows := entries(t, devLog)
	assertHas(t, devRows, KindRemove, "kube/dev.config", "1")
	assertHas(t, devRows, KindRemove, "kube/config", "6")

	// Plugin removal deletes every remaining file and leaves the other plugin.
	if err := s.Put(m, "prod", "kube/prod.config", []byte("P"), []Vault{{Name: "prod"}}, spy); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(m, "dev", "kube/dev.config", []byte("D"), both, spy); err != nil {
		t.Fatal(err)
	}
	if err := s.RemovePlugin(m, both); err != nil {
		t.Fatal(err)
	}
	assertAbsent(t, filepath.Join(s.root, "kubernetes"))
	assertFile(t, filepath.Join(s.root, "git", "git", "prod.gitconfig"), []byte("G"))
	assertFile(t, filepath.Join(s.root, "git", "git", "config"), []byte("prod=G\n"))
	prodRows = entries(t, prodLog)
	devRows = entries(t, devLog)
	assertHas(t, prodRows, KindRemove, "kube/prod.config", "1")
	assertHas(t, devRows, KindRemove, "kube/dev.config", "1")
	sharedSize := strconv.Itoa(len("dev=D\nprod=P\n"))
	assertHas(t, prodRows, KindRemove, "kube/config", sharedSize)
	assertHas(t, devRows, KindRemove, "kube/config", sharedSize)
	assertAuditClean(t, prodLog.dir, prodRows)
	assertAuditClean(t, devLog.dir, devRows)

	// A symlink under the plugin directory stops removal before anything is deleted.
	if err := s.Put(other, "dev", "git/dev.gitconfig", []byte("DG"), []Vault{{Name: "dev"}, {Name: "prod"}}, spy); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	sentinel := filepath.Join(outside, "sentinel")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sentinel, filepath.Join(s.root, "git", "git", "link")); err != nil {
		t.Fatal(err)
	}
	if err := s.RemovePlugin(other, []Vault{{Name: "dev"}, {Name: "prod"}}); !errors.Is(err, ErrSymlink) {
		t.Fatal(err)
	}
	assertFile(t, filepath.Join(s.root, "git", "git", "prod.gitconfig"), []byte("G"))
	body, err := os.ReadFile(sentinel)
	if err != nil || string(body) != "keep" {
		t.Fatalf("sentinel %q %v", body, err)
	}

	if err := s.RemoveVault(m, Vault{Name: "prod"}, []Vault{{Name: "prod"}}, spy); err == nil {
		t.Fatal("removed vault also listed as remaining")
	}
}

func TestConcurrent(t *testing.T) {
	t.Parallel()
	const n = 8
	m := testManifest(t, "kubernetes", `
exports:
  - f/all
  - f/{{vault}}.txt
`)
	s := newStore(t)
	vaults := make([]Vault, n)
	for i := range vaults {
		name := fmt.Sprintf("v%d", i)
		vaults[i] = Vault{Name: name}
		addLog(t, s, name)
	}
	merge := MergerFunc(func(name string, files map[string][]byte) ([]byte, error) {
		if name != "f/all" {
			return nil, fmt.Errorf("name %s", name)
		}
		return []byte(joined(files)), nil
	})
	var wg sync.WaitGroup
	for i := range vaults {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("v%d", i)
			var lastErr error
			for n := 0; n < 5; n++ {
				body := []byte(fmt.Sprintf("%s-%d", name, n))
				lastErr = s.Put(m, name, "f/"+name+".txt", body, vaults, merge)
				if lastErr != nil {
					break
				}
			}
			if lastErr != nil {
				t.Errorf("put %s: %v", name, lastErr)
			}
		}(i)
	}
	wg.Wait()

	want := map[string][]byte{}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("v%d", i)
		body := []byte(fmt.Sprintf("%s-4", name))
		want[name] = body
		assertFile(t, filepath.Join(s.root, "kubernetes", "f", name+".txt"), body)
	}
	assertFile(t, filepath.Join(s.root, "kubernetes", "f", "all"), []byte(joined(want)))

	// Two plugins, one vault log, in parallel.
	s2 := newStore(t)
	addLog(t, s2, "prod")
	plugs := map[string]*manifest.Manifest{}
	for _, id := range []string{"kubernetes", "git"} {
		plugs[id] = testManifest(t, id, `
exports:
  - f/all
  - f/{{vault}}.txt
`)
	}
	var wg2 sync.WaitGroup
	for _, id := range []string{"kubernetes", "git"} {
		wg2.Add(1)
		go func(id string) {
			defer wg2.Done()
			plug := plugs[id]
			for i := 0; i < 20; i++ {
				err := s2.Put(plug, "prod", "f/prod.txt", []byte(fmt.Sprintf("%s-%d", id, i)), []Vault{{Name: "prod"}}, merge)
				if err != nil {
					t.Errorf("%s: %v", id, err)
					return
				}
			}
		}(id)
	}
	wg2.Wait()
	assertFile(t, filepath.Join(s2.root, "kubernetes", "f", "prod.txt"), []byte("kubernetes-19"))
	assertFile(t, filepath.Join(s2.root, "git", "f", "prod.txt"), []byte("git-19"))
}

func TestAuditorRejected(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	logDir := addLog(t, s, "prod")
	tests := []struct {
		name  string
		vault string
		a     Auditor
	}{
		{name: "empty", vault: ""},
		{name: "slash", vault: "a/b"},
		{name: "dotdot", vault: ".."},
		{name: "nil auditor", vault: "dev"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := s.SetAuditor(tt.vault, tt.a); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
	if err := s.SetAuditor("prod", nil); err == nil {
		t.Fatal("nil auditor")
	}
	// The existing log is still the one that was registered.
	if got := s.auditor("prod"); got == nil {
		t.Fatal("auditor cleared")
	}
	_ = logDir
	if err := (*Store)(nil).SetAuditor("prod", spyAuditor{}); err == nil {
		t.Fatal("nil store")
	}
}

type logDir struct {
	*audit.Log
	dir string
}

type mergeCall struct {
	name  string
	files map[string]string
}

type spyMerge struct {
	mu    sync.Mutex
	calls []mergeCall
	fn    func(name string, files map[string][]byte) ([]byte, error)
	fail  error
	big   bool
}

func (s *spyMerge) Merge(name string, files map[string][]byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := map[string]string{}
	for k, v := range files {
		cp[k] = string(v)
	}
	s.calls = append(s.calls, mergeCall{name: name, files: cp})
	if s.fail != nil {
		return nil, s.fail
	}
	if s.big {
		return bytes.Repeat([]byte("x"), int(MaxFileBytes)+1), nil
	}
	if s.fn != nil {
		return s.fn(name, files)
	}
	return []byte(joined(files)), nil
}

func (s *spyMerge) n() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func (s *spyMerge) lastName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.calls) == 0 {
		return ""
	}
	return s.calls[len(s.calls)-1].name
}

func (s *spyMerge) snapshot() []mergeCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

type spyAuditor struct{}

func (spyAuditor) Append(audit.Entry) (audit.Entry, error) { return audit.Entry{}, nil }

func joined(files map[string][]byte) string {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, files[k])
	}
	return b.String()
}

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func addLog(t *testing.T, s *Store, vault string) logDir {
	t.Helper()
	dir := t.TempDir()
	l, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetAuditor(vault, l); err != nil {
		t.Fatal(err)
	}
	return logDir{Log: l, dir: dir}
}

func entries(t *testing.T, l logDir) []audit.Entry {
	t.Helper()
	got, err := l.Query(audit.Filter{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func assertHas(t *testing.T, rows []audit.Entry, kind, name, size string) {
	t.Helper()
	for _, row := range rows {
		if row.Kind == kind && row.Fields[FieldName] == name && row.Fields[FieldSize] == size {
			return
		}
	}
	t.Fatalf("missing %s %s size %s in %#v", kind, name, size, rows)
}

func assertAuditClean(t *testing.T, dir string, rows []audit.Entry) {
	t.Helper()
	for _, row := range rows {
		for k, v := range row.Fields {
			if strings.Contains(v, secretBody) || strings.Contains(k, secretBody) {
				t.Fatalf("audit field %s contains the file body", k)
			}
		}
	}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte(secretBody)) {
			t.Errorf("%s contains the file body", filepath.Base(path))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func assertFile(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s = %q, want %q", path, got, want)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		t.Fatalf("%s mode %v", path, info.Mode())
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("%s perm %o", path, info.Mode().Perm())
	}
}

func assertDir(t *testing.T, path string, perm os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		t.Fatalf("%s mode %v", path, info.Mode())
	}
	if info.Mode().Perm() != perm {
		t.Fatalf("%s perm %o, want %o", path, info.Mode().Perm(), perm)
	}
}

func assertAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s present (%v)", path, err)
	}
}

func kubeManifest(t *testing.T) *manifest.Manifest {
	t.Helper()
	return testManifest(t, "kubernetes", `
exports:
  - kube/config
  - kube/{{vault}}.config
`)
}

func testManifest(t *testing.T, id, body string) *manifest.Manifest {
	t.Helper()
	doc := fmt.Sprintf("manifest: 1\nid: %s\nname: Name\nversion: \"0.1.0\"\nprotocol: cv.plugin.v1\nauthor: Test\nrepository: github.com/acme/cv-%s\n%s\nassets:\n  plugin.wasm: %q\n", id, id, body, wasmDigest)
	m, err := manifest.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, doc)
	}
	return m
}
