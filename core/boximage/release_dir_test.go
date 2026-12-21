package boximage

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/releases"
)

// dirSource serves a folder as release loginbox/v<Version>.
type dirSource struct{ dir string }

func (d dirSource) Latest(context.Context, releases.Repo) (releases.Release, error) {
	return releases.Release{}, releases.ErrNotFound
}
func (d dirSource) Get(_ context.Context, _ releases.Repo, tag string) (releases.Release, error) {
	ents, err := os.ReadDir(d.dir)
	if err != nil {
		return releases.Release{}, err
	}
	rel := releases.Release{Tag: tag, Immutable: true}
	for _, e := range ents {
		st, _ := e.Info()
		rel.Assets = append(rel.Assets, releases.Asset{Name: e.Name(), Size: st.Size(), URL: e.Name()})
	}
	return rel, nil
}
func (d dirSource) Open(_ context.Context, a releases.Asset) (io.ReadCloser, error) {
	return os.Open(filepath.Join(d.dir, a.URL))
}

// Opt-in: BOXIMAGE_RELEASE_DIR=<package.sh output> checks a real package
// end to end, for BOXIMAGE_ARCH (default: this binary's architecture). The
// release workflow runs it for every architecture before publishing.
func TestFetchARealPackage(t *testing.T) {
	dir := os.Getenv("BOXIMAGE_RELEASE_DIR")
	if dir == "" {
		t.Skip("set BOXIMAGE_RELEASE_DIR to a package.sh output")
	}
	f := &Fetcher{Dir: filepath.Join(t.TempDir(), "loginbox"), Source: dirSource{dir}, Repo: releases.Repo{Owner: "dlebee", Name: "credential-vault"}, Arch: os.Getenv("BOXIMAGE_ARCH")}
	if err := f.Fetch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	sums, _ := os.ReadFile(filepath.Join(f.Dir, "SHA256SUMS"))
	want, err := releases.ParseSums(sums)
	if err != nil || len(want) != 3 {
		t.Fatalf("sums %v %v", want, err)
	}
	for n, d := range want {
		if err := hashFile(filepath.Join(f.Dir, n), d); err != nil {
			t.Fatal(err)
		}
	}
	if want := os.Getenv("BOXIMAGE_EXPECT_SUMS"); want != "" {
		a, _ := os.ReadFile(filepath.Join(f.Dir, "SHA256SUMS"))
		b, _ := os.ReadFile(want)
		if string(a) != string(b) {
			t.Fatalf("installed sums differ from %s", want)
		}
	}
}
