package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/releases"
)

type nextSource struct{ calls int }

func (n *nextSource) Latest(context.Context, releases.Repo) (releases.Release, error) {
	n.calls++
	return releases.Release{}, releases.ErrNotFound
}
func (n *nextSource) Get(context.Context, releases.Repo, string) (releases.Release, error) {
	n.calls++
	return releases.Release{}, releases.ErrNotFound
}
func (n *nextSource) Open(context.Context, releases.Asset) (io.ReadCloser, error) {
	n.calls++
	return nil, releases.ErrNotFound
}

func TestDevReleasesRouting(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "git", "cvplugin.yaml"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	next := &nextSource{}
	d := devReleases{dir: dir, next: next}
	if _, ok := d.folder(releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/git"}); !ok {
		t.Fatal("official plugin not served locally")
	}
	for _, r := range []releases.Repo{
		{Owner: "someone", Name: "credential-vault", Path: "plugins/git"},
		{Owner: "dlebee", Name: "credential-vault", Path: "plugins/kubernetes"},
		{Owner: "dlebee", Name: "credential-vault", Path: "plugins/../git"},
		{Owner: "dlebee", Name: "credential-vault", Path: "git"},
	} {
		if _, ok := d.folder(r); ok {
			t.Fatalf("%+v served locally", r)
		}
	}
	_, _ = d.Latest(context.Background(), releases.Repo{Owner: "someone", Name: "x"})
	if next.calls != 1 {
		t.Fatal("other repositories must go to GitHub")
	}
	for _, u := range []string{
		"file://" + filepath.Join(dir, "x.bin"),
		"file://" + filepath.Join(dir, "git", "sub", "x.bin"),
		"file:///etc/passwd",
	} {
		if _, err := d.Open(context.Background(), releases.Asset{Name: "x.bin", URL: u}); err == nil {
			t.Fatalf("opened %s", u)
		}
	}
}

// Set CV_DEV_PLUGINS to the bundle's Resources/dev-plugins to check that
// every bundled plugin reads as a release.
func TestDevReleasesBundled(t *testing.T) {
	dir := os.Getenv("CV_DEV_PLUGINS")
	if dir == "" {
		t.Skip("CV_DEV_PLUGINS not set")
	}
	d := devReleases{dir: dir, next: &nextSource{}}
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) == 0 {
		t.Fatalf("read %s: %v", dir, err)
	}
	for _, e := range ents {
		rel, err := d.Latest(context.Background(), releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/" + e.Name()})
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		if !rel.Immutable {
			t.Fatalf("%s: bundled release is not immutable", e.Name())
		}
		t.Logf("%s %s %d assets", e.Name(), rel.Tag, len(rel.Assets))
	}
}

func TestSyncDevPlugins(t *testing.T) {
	root := t.TempDir()
	res := t.TempDir()
	lay := BundleLayout{Resources: res}
	src := filepath.Join(res, "dev-plugins", "git")
	dst := filepath.Join(root, "plugins", "prod", "git", "0.1.0")
	other := filepath.Join(root, "plugins", "prod", "git", "0.0.9")
	for _, d := range []string{src, dst, other} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(dir, name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(src, "cvplugin.yaml", "id: git\nversion: \"0.1.0\"\n")
	write(src, "plugin.wasm", "new wasm")
	write(src, "SHA256SUMS", "new sums")
	write(dst, "plugin.wasm", "old wasm")
	write(dst, "SHA256SUMS", "old sums")
	write(dst, "tools.lock", "lock")
	write(other, "plugin.wasm", "older wasm")
	write(other, "SHA256SUMS", "older sums")

	got := syncDevPlugins(root, lay)
	if len(got) != 1 || got[0] != "prod/git" {
		t.Fatalf("updated %v", got)
	}
	read := func(dir, name string) string {
		b, _ := os.ReadFile(filepath.Join(dir, name))
		return string(b)
	}
	if read(dst, "plugin.wasm") != "new wasm" || read(dst, "SHA256SUMS") != "new sums" || read(dst, "tools.lock") != "lock" {
		t.Fatal("same-version plugin not refreshed, or its tool lock was lost")
	}
	if read(other, "plugin.wasm") != "older wasm" {
		t.Fatal("another version was overwritten")
	}
	if again := syncDevPlugins(root, lay); len(again) != 0 {
		t.Fatalf("second run updated %v", again)
	}
	old := appVersion
	appVersion = "0.2.0"
	defer func() { appVersion = old }()
	write(dst, "SHA256SUMS", "old sums")
	if rel := syncDevPlugins(root, lay); len(rel) != 0 {
		t.Fatal("a release build must never rewrite installed plugins")
	}
}

// A release build reads GitHub with the official repository id pinned:
// without the pin every release lookup is refused.
func TestReleaseBuildPinsOfficialRepoID(t *testing.T) {
	old := appVersion
	appVersion = "0.7.0"
	t.Cleanup(func() { appVersion = old })
	gh, ok := pluginSource(BundleLayout{Resources: t.TempDir()}, nil).(*releases.GitHub)
	if !ok {
		t.Fatalf("release build source is %T, want *releases.GitHub", gh)
	}
	if got := gh.ExpectedIDs["dlebee/credential-vault"]; got != 1501389013 {
		t.Fatalf("pinned id = %d, want 1501389013", got)
	}
}
