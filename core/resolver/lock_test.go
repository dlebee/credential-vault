package resolver

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	sumA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	sumB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	sumC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func TestSaveLoadStable(t *testing.T) {
	t.Parallel()
	lock := Lock{
		Plugin:  "azure-cli",
		Version: "0.1.0",
		Arch:    "arm64",
		Tools: []Locked{
			{
				Name: "kubelogin", Version: "0.2.22",
				URL: "https://example.com/kubelogin", SHA256: strings.ToUpper(sumB),
				VerifiedBy: "github:Azure/kubelogin", Range: ">=0.2.22 <0.3", Optional: true,
			},
			{
				Name: "az", Version: "2.94.1",
				URL: "https://example.com/az?a=1&b=2", SHA256: "sha256:" + sumA,
				Size: 12, VerifiedBy: "pin", Range: "2.94.1",
			},
		},
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "azure-cli.lock.json")
	if err := os.WriteFile(path, []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, lock); err != nil {
		t.Fatal(err)
	}
	if lock.Tools[0].Name != "kubelogin" {
		t.Fatal("Save reordered the caller's tools")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{
  "plugin": "azure-cli",
  "version": "0.1.0",
  "arch": "arm64",
  "tools": [
    {
      "name": "az",
      "version": "2.94.1",
      "url": "https://example.com/az?a=1&b=2",
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "size": 12,
      "verifiedBy": "pin",
      "range": "2.94.1"
    },
    {
      "name": "kubelogin",
      "version": "0.2.22",
      "url": "https://example.com/kubelogin",
      "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "verifiedBy": "github:Azure/kubelogin",
      "range": ">=0.2.22 <0.3",
      "optional": true
    }
  ]
}
`
	if string(got) != want {
		t.Fatalf("json:\n%s", got)
	}
	again := filepath.Join(dir, "again.lock.json")
	if err := Save(again, lock); err != nil {
		t.Fatal(err)
	}
	got2, err := os.ReadFile(again)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, got2) {
		t.Fatal("two saves differed")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Plugin != "azure-cli" || loaded.Arch != "arm64" || len(loaded.Tools) != 2 {
		t.Fatalf("%+v", loaded)
	}
	if loaded.Tools[0].Name != "az" || loaded.Tools[0].SHA256 != sumA || loaded.Tools[0].Size != 12 {
		t.Fatalf("az %+v", loaded.Tools[0])
	}
	if !loaded.Tools[1].Optional || loaded.Tools[1].SHA256 != sumB {
		t.Fatalf("kubelogin %+v", loaded.Tools[1])
	}
	empty := Lock{Plugin: "shell", Version: "0.1.0", Arch: "arm64"}
	emptyPath := filepath.Join(dir, "shell.lock.json")
	if err := Save(emptyPath, empty); err != nil {
		t.Fatal(err)
	}
	loaded, err = Load(emptyPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Tools == nil || len(loaded.Tools) != 0 {
		t.Fatalf("tools %#v", loaded.Tools)
	}
}

func TestLoadRejects(t *testing.T) {
	t.Parallel()
	good := `{
  "plugin": "git",
  "version": "0.1.0",
  "arch": "arm64",
  "tools": []
}
`
	tool := `{
      "name": "git",
      "version": "2.45.4",
      "url": "https://example.com/git",
      "sha256": "` + sumA + `",
      "verifiedBy": "pin",
      "range": "2.45.4"
    }`
	withTool := strings.Replace(good, `"tools": []`, `"tools": [`+tool+`]`, 1)
	two := strings.Replace(good, `"tools": []`, `"tools": [`+tool+`,`+tool+`]`, 1)
	cases := []struct {
		name string
		body string
		want string
	}{
		{name: "unknown field", body: strings.Replace(good, `"arch": "arm64",`, `"arch": "arm64", "extra": 1,`, 1), want: "unknown"},
		{name: "trailing", body: good + "\n{}", want: "extra"},
		{name: "duplicate", body: two, want: "twice"},
		{name: "bad digest", body: strings.Replace(withTool, sumA, "abcd", 1), want: "sha256"},
		{name: "missing plugin", body: strings.Replace(good, `"plugin": "git",`, `"plugin": "",`, 1), want: "plugin"},
		{name: "directory traversal arch", body: strings.Replace(good, `"arm64"`, `"../arm64"`, 1), want: "arch"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "lock.json")
			if err := os.WriteFile(path, []byte(tt.body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
	t.Run("missing file", func(t *testing.T) {
		t.Parallel()
		_, err := Load(filepath.Join(t.TempDir(), "nope.json"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	})
}

func TestDiff(t *testing.T) {
	t.Parallel()
	kubectl := func(ver, sum, rng string) Locked {
		return Locked{
			Name: "kubectl", Version: ver, URL: "https://example.com/kubectl",
			SHA256: sum, Size: 4, VerifiedBy: "dl.k8s.io", Range: rng,
		}
	}
	gh := Locked{
		Name: "gh", Version: "2.4.3", URL: "https://example.com/gh",
		SHA256: sumB, Size: 3, VerifiedBy: "github:acme/mytool", Range: "^2.1",
	}
	oldLock := Lock{Plugin: "kubernetes", Tools: []Locked{kubectl("1.38.4", sumA, ">=1.36 <1.40")}}
	cases := []struct {
		name    string
		old     Lock
		new     Lock
		added   []string
		removed []string
		changed []string
		asks    bool
		wantErr string
	}{
		{
			name:    "version moves",
			old:     oldLock,
			new:     Lock{Plugin: "kubernetes", Tools: []Locked{kubectl("1.39.8", sumC, ">=1.36 <1.40")}},
			changed: []string{"kubectl"},
		},
		{
			name:  "new tool waits",
			old:   oldLock,
			new:   Lock{Plugin: "kubernetes", Tools: []Locked{kubectl("1.38.4", sumA, ">=1.36 <1.40"), gh}},
			added: []string{"gh"},
			asks:  true,
		},
		{
			name:    "removed",
			old:     Lock{Plugin: "git", Tools: []Locked{gh, kubectl("1.38.4", sumA, "1.38.4")}},
			new:     Lock{Plugin: "git", Tools: []Locked{kubectl("1.38.4", sumA, "1.38.4")}},
			removed: []string{"gh"},
		},
		{
			name:    "range only",
			old:     oldLock,
			new:     Lock{Plugin: "kubernetes", Tools: []Locked{kubectl("1.38.4", sumA, ">=1.38 <1.40")}},
			changed: []string{"kubectl"},
		},
		{
			name: "same file",
			old:  Lock{Plugin: "kubernetes", Tools: []Locked{gh, kubectl("1.38.4", sumA, ">=1.36 <1.40")}},
			new:  Lock{Plugin: "kubernetes", Tools: []Locked{kubectl("1.38.4", sumA, ">=1.36 <1.40"), gh}},
		},
		{
			name:    "duplicate",
			old:     Lock{Plugin: "kubernetes", Tools: []Locked{kubectl("1.38.4", sumA, "1.38.4"), kubectl("1.39.8", sumC, "1.39.8")}},
			new:     oldLock,
			wantErr: "twice",
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d, err := Diff(tt.old, tt.new)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if d.AsksForNewTools() != tt.asks {
				t.Fatalf("AsksForNewTools %v, added %v", d.AsksForNewTools(), namesOf(d.Added))
			}
			if strings.Join(namesOf(d.Added), ",") != strings.Join(tt.added, ",") {
				t.Fatalf("added %v", namesOf(d.Added))
			}
			if strings.Join(namesOf(d.Removed), ",") != strings.Join(tt.removed, ",") {
				t.Fatalf("removed %v", namesOf(d.Removed))
			}
			gotChanged := make([]string, len(d.Changed))
			for i, c := range d.Changed {
				gotChanged[i] = c.Name
				if c.Old.Name != c.Name || c.New.Name != c.Name {
					t.Fatalf("change %+v", c)
				}
			}
			if strings.Join(gotChanged, ",") != strings.Join(tt.changed, ",") {
				t.Fatalf("changed %v", gotChanged)
			}
			if d.Added == nil || d.Removed == nil || d.Changed == nil {
				t.Fatal("nil slice")
			}
		})
	}
}

func namesOf(tools []Locked) []string {
	out := make([]string, len(tools))
	for i, tool := range tools {
		out[i] = tool.Name
	}
	return out
}

func TestMergeVault(t *testing.T) {
	t.Parallel()
	k := func(ver, sum, rng string, size int64) Locked {
		return Locked{
			Name: "kubectl", Version: ver, URL: "https://example.com/" + ver,
			SHA256: sum, Size: size, VerifiedBy: "dl.k8s.io", Range: rng,
		}
	}
	cases := []struct {
		name    string
		locks   []Lock
		version string
		sum     string
		url     string
		by      string
		size    int64
		plugins []string
		reason  string
		wantErr string
	}{
		{
			name: "highest that fits",
			locks: []Lock{
				{Plugin: "kubernetes", Version: "0.2.0", Arch: "arm64", Tools: []Locked{k("1.39.8", sumA, ">=1.36 <1.40", 8)}},
				{Plugin: "other", Version: "0.1.0", Arch: "arm64", Tools: []Locked{k("1.38.4", sumB, ">=1.36 <1.40", 7)}},
			},
			version: "1.39.8", sum: sumA, url: "https://example.com/1.39.8", by: "dl.k8s.io", size: 8,
			plugins: []string{"kubernetes", "other"},
		},
		{
			name: "tighter range drops the higher lock",
			locks: []Lock{
				{Plugin: "kubernetes", Version: "0.2.0", Arch: "arm64", Tools: []Locked{k("1.39.8", sumA, ">=1.36 <1.40", 8)}},
				{Plugin: "buddy", Version: "0.1.0", Arch: "arm64", Tools: []Locked{k("1.40.1", sumB, ">=1.38 <1.41", 9)}},
			},
			version: "1.39.8", sum: sumA, url: "https://example.com/1.39.8", by: "dl.k8s.io", size: 8,
			plugins: []string{"buddy", "kubernetes"},
		},
		{
			name: "disjoint ranges",
			locks: []Lock{
				{Plugin: "kubernetes", Version: "0.2.0", Arch: "arm64", Tools: []Locked{k("1.37.2", sumA, ">=1.36 <1.38", 4)}},
				{Plugin: "buddy", Version: "0.1.0", Arch: "arm64", Tools: []Locked{k("1.39.1", sumB, ">=1.39 <1.40", 4)}},
			},
			reason: ConflictRange,
		},
		{
			name: "same version different length",
			locks: []Lock{
				{Plugin: "kubernetes", Version: "0.2.0", Arch: "arm64", Tools: []Locked{k("1.39.8", sumA, "1.39.8", 8)}},
				{Plugin: "buddy", Version: "0.1.0", Arch: "arm64", Tools: []Locked{k("1.39.8", sumA, "1.39.8", 9)}},
			},
			reason: ConflictFile,
		},
		{
			name: "same version different bytes",
			locks: []Lock{
				{Plugin: "kubernetes", Version: "0.2.0", Arch: "arm64", Tools: []Locked{k("1.39.8", sumA, "1.39.8", 8)}},
				{Plugin: "buddy", Version: "0.1.0", Arch: "arm64", Tools: []Locked{k("1.39.8", sumB, ">=1.39 <1.40", 8)}},
			},
			reason: ConflictFile,
		},
		{
			name: "pin fills a range and keeps the upstream verifier",
			locks: []Lock{
				{Plugin: "azure-cli", Version: "0.1.0", Arch: "arm64", Tools: []Locked{{
					Name: "az", Version: "2.94.1", URL: "https://example.com/pin", SHA256: sumA,
					VerifiedBy: "pin", Range: "2.94.1",
				}}},
				{Plugin: "other", Version: "0.2.0", Arch: "arm64", Tools: []Locked{{
					Name: "az", Version: "2.94.1", URL: "https://example.com/upstream", SHA256: sumA,
					Size: 50, VerifiedBy: "pypi:azure", Range: ">=2.94 <3",
				}}},
			},
			version: "2.94.1", sum: sumA, url: "https://example.com/pin", by: "pypi:azure", size: 50,
			plugins: []string{"azure-cli", "other"},
		},
		{
			name: "one plugin",
			locks: []Lock{
				{Plugin: "git", Version: "0.1.0", Arch: "amd64", Tools: []Locked{{
					Name: "git", Version: "2.45.4", URL: "https://example.com/git", SHA256: sumC,
					Size: 3, VerifiedBy: "pin", Range: ">=2.45 <3",
				}}},
			},
			version: "2.45.4", sum: sumC, url: "https://example.com/git", by: "pin", size: 3,
			plugins: []string{"git"},
		},
		{
			name:    "plugin twice",
			locks:   []Lock{{Plugin: "git", Version: "0.1.0", Arch: "arm64"}, {Plugin: "git", Version: "0.2.0", Arch: "arm64"}},
			wantErr: "twice",
		},
		{
			name: "arch mismatch",
			locks: []Lock{
				{Plugin: "git", Version: "0.1.0", Arch: "arm64"},
				{Plugin: "shell", Version: "0.1.0", Arch: "amd64"},
			},
			wantErr: "arch",
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := MergeVault(tt.locks)
			if tt.reason != "" {
				var ce *ConflictError
				if !errors.As(err, &ce) || ce.Reason != tt.reason || ce.Tool == "" {
					t.Fatalf("got %v", err)
				}
				if len(ce.Wants) != 2 {
					t.Fatalf("wants %+v", ce.Wants)
				}
				text := err.Error()
				for _, w := range ce.Wants {
					if !strings.Contains(text, w.Plugin) || !strings.Contains(text, w.Range) || !strings.Contains(text, w.Version) {
						t.Fatalf("error %q missing %+v", text, w)
					}
				}
				return
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Tools) != 1 {
				t.Fatalf("%+v", got.Tools)
			}
			tool := got.Tools[0]
			if tool.Version != tt.version || tool.SHA256 != tt.sum || tool.URL != tt.url || tool.VerifiedBy != tt.by || tool.Size != tt.size {
				t.Fatalf("%+v", tool)
			}
			if strings.Join(pluginIDs(tool), ",") != strings.Join(tt.plugins, ",") {
				t.Fatalf("needed %v", pluginIDs(tool))
			}
			if tool.Locked().URL != tool.URL || tool.Locked().SHA256 != tool.SHA256 {
				t.Fatalf("Locked %+v", tool.Locked())
			}
		})
	}
	t.Run("empty", func(t *testing.T) {
		t.Parallel()
		got, err := MergeVault(nil)
		if err != nil || got.Tools == nil || len(got.Tools) != 0 {
			t.Fatalf("%+v %v", got, err)
		}
	})
}

func pluginIDs(tool VaultTool) []string {
	out := make([]string, len(tool.NeededBy))
	for i, n := range tool.NeededBy {
		out[i] = n.Plugin
	}
	return out
}
