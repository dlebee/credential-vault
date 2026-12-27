package bootsum

import (
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func pageTree(t *testing.T) (string, map[string][]byte) {
	t.Helper()
	dir := t.TempDir()
	files := map[string][]byte{
		"index.html":         []byte("<div id=app></div>"),
		"assets/app.js":      []byte("start()"),
		"assets/app.css":     []byte("body{}"),
		"assets/deep/a b.js": []byte("spaces in a name"),
		"empty.txt":          nil,
	}
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, files
}

func TestDecidePages(t *testing.T) {
	if sum, err := DecidePages("", false); sum != nil || err != nil {
		t.Fatalf("development build without a digest: %v, %v", sum, err)
	}
	if _, err := DecidePages("", true); !errors.Is(err, ErrNoPagePin) {
		t.Fatalf("packaged build without a digest: %v", err)
	}
	for _, bad := range []string{"abcd", strings.Repeat("zz", 32), strings.Repeat("ab", 33)} {
		if _, err := DecidePages(bad, false); err == nil {
			t.Errorf("%q passed", bad)
		}
	}
	sum, err := DecidePages(strings.Repeat("ab", 32), true)
	if err != nil || sum == nil || sum[0] != 0xab {
		t.Fatalf("%v, %v", sum, err)
	}
}

// The pages are served only when every file is the one the app was built
// with, and then from what was read for the check.
func TestLoadPages(t *testing.T) {
	dir, files := pageTree(t)
	want, err := TreeDigest(files)
	if err != nil {
		t.Fatal(err)
	}
	got, err := LoadPages(dir, want)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(files) || string(got["assets/app.js"]) != "start()" {
		t.Fatalf("loaded %d files", len(got))
	}
	// A file Finder leaves behind is neither an error nor a page.
	if err := os.WriteFile(filepath.Join(dir, "assets", ".DS_Store"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err = LoadPages(dir, want); err != nil || got["assets/.DS_Store"] != nil {
		t.Fatalf("with a .DS_Store: %v", err)
	}

	change := map[string]func(dir string) error{
		"a script changed": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "assets", "app.js"), []byte("steal()"), 0o644)
		},
		"a script added": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "assets", "more.js"), []byte("steal()"), 0o644)
		},
		"a file removed": func(dir string) error { return os.Remove(filepath.Join(dir, "empty.txt")) },
		"a file renamed": func(dir string) error {
			return os.Rename(filepath.Join(dir, "assets", "app.css"), filepath.Join(dir, "assets", "app2.css"))
		},
		"a file moved to another folder": func(dir string) error {
			return os.Rename(filepath.Join(dir, "assets", "app.css"), filepath.Join(dir, "app.css"))
		},
		"a file replaced by a link to the same bytes": func(dir string) error {
			p := filepath.Join(dir, "assets", "app.js")
			if err := os.Rename(p, filepath.Join(filepath.Dir(dir), "elsewhere.js")); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(filepath.Dir(dir), "elsewhere.js"), p)
		},
	}
	for name, do := range change {
		dir, files := pageTree(t)
		want, _ := TreeDigest(files)
		if err := do(dir); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPages(dir, want); !errors.Is(err, ErrPages) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Two files whose names and contents run together differently are not
// the same set.
func TestTreeDigestKeepsNamesAndContentsApart(t *testing.T) {
	a, _ := TreeDigest(map[string][]byte{"a": []byte("b"), "c": nil})
	b, _ := TreeDigest(map[string][]byte{"a": nil, "c": []byte("b")})
	c, _ := TreeDigest(map[string][]byte{"a": []byte("b")})
	if a == b || a == c {
		t.Fatal("different sets, one digest")
	}
	for _, bad := range []string{"", "a\nb", "/abs", `a\b`} {
		if _, err := TreeDigest(map[string][]byte{bad: nil}); err == nil {
			t.Errorf("name %q passed", bad)
		}
	}
}

// The packaging script and the app must come to the same digest, or
// every packaged app refuses its own pages.
func TestPagePinScriptAgrees(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the script is for the macOS packaging")
	}
	if _, err := exec.LookPath("shasum"); err != nil {
		t.Skip("no shasum:", err)
	}
	script, err := filepath.Abs("../macos/packaging/page-pin.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir, files := pageTree(t)
	if err := os.WriteFile(filepath.Join(dir, ".DS_Store"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", script, dir).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want, _ := TreeDigest(files)
	if got := strings.TrimSpace(string(out)); got != hex.EncodeToString(want[:]) {
		t.Fatalf("script %s, app %s", got, hex.EncodeToString(want[:]))
	}
	sum, err := DecidePages(strings.TrimSpace(string(out)), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPages(dir, *sum); err != nil {
		t.Fatal(err)
	}

	// A link in the folder stops the packaging, as it stops the app.
	if err := os.Symlink("index.html", filepath.Join(dir, "link.html")); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", script, dir).CombinedOutput(); err == nil {
		t.Fatalf("a link was packaged: %s", out)
	}
	// No pages built: nothing printed, and the build has no digest.
	if out, err := exec.Command("sh", script, t.TempDir()).CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("empty folder: %v %q", err, out)
	}
}
