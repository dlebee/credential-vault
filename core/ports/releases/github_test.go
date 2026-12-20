package releases

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNilAndCancelled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	repo := Repo{Owner: "acme", Name: "widgets"}
	g := &GitHub{
		BaseURL:     "https://127.0.0.1:1",
		ExpectedIDs: map[string]int64{"acme/widgets": 1},
	}
	if _, err := g.Latest(nil, repo); err == nil || !strings.Contains(err.Error(), "nil context") {
		t.Fatalf("Latest nil: %v", err)
	}
	if _, err := g.Latest(ctx, repo); !errors.Is(err, context.Canceled) {
		t.Fatalf("Latest canceled: %v", err)
	}
	if _, err := g.Get(ctx, repo, "v1.0.0"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get canceled: %v", err)
	}
	asset := Asset{Name: "a.bin", Size: 1, URL: "https://127.0.0.1:1/a.bin"}
	if _, err := g.Open(ctx, asset); !errors.Is(err, context.Canceled) {
		t.Fatalf("Open canceled: %v", err)
	}
	var nilGit *GitHub
	if _, err := nilGit.Latest(context.Background(), repo); err == nil || !strings.Contains(err.Error(), "nil") {
		t.Fatalf("nil github: %v", err)
	}

	dir := t.TempDir()
	f := &LocalFolder{Dir: dir}
	if _, err := f.Latest(ctx, repo); !errors.Is(err, context.Canceled) {
		t.Fatalf("folder canceled: %v", err)
	}
	if _, err := f.Latest(nil, repo); err == nil || !strings.Contains(err.Error(), "nil context") {
		t.Fatalf("folder nil: %v", err)
	}
	var nilFolder *LocalFolder
	if _, err := nilFolder.Latest(context.Background(), repo); err == nil || !strings.Contains(err.Error(), "nil") {
		t.Fatalf("nil folder: %v", err)
	}
}

func TestGitHubRefusesBeforeDial(t *testing.T) {
	t.Parallel()
	g := &GitHub{BaseURL: "https://127.0.0.1:1", ExpectedIDs: map[string]int64{"acme/widgets": 1}}
	repo := Repo{Owner: "acme", Name: "widgets"}
	ctx := context.Background()

	if _, err := g.Latest(ctx, Repo{Owner: "../acme", Name: "widgets"}); err == nil || strings.Contains(err.Error(), "connection") {
		t.Fatalf("bad owner: %v", err)
	}
	if _, err := (&GitHub{BaseURL: "http://127.0.0.1:1", ExpectedIDs: g.ExpectedIDs}).Latest(ctx, repo); !errors.Is(err, ErrScheme) {
		t.Fatalf("http base: %v", err)
	}
	if _, err := (&GitHub{BaseURL: "https://user:pass@127.0.0.1:1", ExpectedIDs: g.ExpectedIDs}).Latest(ctx, repo); !errors.Is(err, ErrScheme) {
		t.Fatalf("userinfo base: %v", err)
	}

	over := Asset{Name: "a.bin", Size: MaxAssetBytes + 1, URL: "https://127.0.0.1:1/a.bin"}
	if _, err := g.Open(ctx, over); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize: %v", err)
	}
	if _, err := g.Open(ctx, Asset{Name: "a.bin", Size: 1, URL: "http://127.0.0.1:1/a.bin"}); !errors.Is(err, ErrScheme) {
		t.Fatalf("http asset: %v", err)
	}
	if _, err := g.Open(ctx, Asset{Name: "a.bin", Size: 1, URL: "https://user:pass@127.0.0.1:1/a.bin"}); err == nil || !strings.Contains(err.Error(), "userinfo") {
		t.Fatalf("userinfo asset: %v", err)
	}
	pub := &GitHub{BaseURL: "https://api.github.com"}
	_, err := pub.Open(ctx, Asset{Name: "a.bin", Size: 1, URL: "https://127.0.0.1/a.bin"})
	if err == nil || !strings.Contains(err.Error(), "download host") || strings.Contains(err.Error(), "dial") {
		t.Fatalf("public host: %v", err)
	}
	if _, err := (&GitHub{}).Latest(ctx, repo); err == nil || !strings.Contains(err.Error(), "not pinned") {
		t.Fatalf("unpinned: %v", err)
	}
}

func TestPortDoesNotImportFakes(t *testing.T) {
	t.Parallel()
	hits, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range hits {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		body, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "core/fakes/") {
			t.Fatalf("%s imports a fakes package", name)
		}
	}
}
