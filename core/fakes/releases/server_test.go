//go:build fakes

package releases_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/dlebee/credential-vault/core/fakes/releases"
	port "github.com/dlebee/credential-vault/core/ports/releases"
)

func TestGitHubAgainstFake(t *testing.T) {
	t.Parallel()
	srv := newCatalog(t)
	src := client(t, srv, nil, 0)
	ctx := context.Background()
	widgets := port.Repo{Owner: "acme", Name: "widgets"}

	rel, err := src.Latest(ctx, widgets)
	if err != nil {
		t.Fatal(err)
	}
	if rel.Tag != "v1.2.0" || rel.RepoID != 42 || rel.Immutable {
		t.Fatalf("latest %+v", rel)
	}
	if srv.Seen("page=2") == 0 {
		t.Fatal("latest did not follow a second page")
	}
	if srv.Seen("/releases/latest") != 0 {
		t.Fatal("client called /releases/latest")
	}

	t.Run("immutable and draft", func(t *testing.T) {
		got, err := src.Get(ctx, widgets, "v1.0.0")
		if err != nil {
			t.Fatal(err)
		}
		if !got.Immutable || got.RepoID != 42 {
			t.Fatalf("%+v", got)
		}
		if _, err := src.Get(ctx, widgets, "v9.9.9"); !errors.Is(err, port.ErrNotFound) {
			t.Fatalf("draft: %v", err)
		}
		names := assetNames(got)
		if names["partial.bin"] {
			t.Fatalf("unfinished asset was kept: %+v", got.Assets)
		}
		sums, files := download(t, src, got)
		if err := port.VerifyFiles(sums, files); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("tampered and redirect", func(t *testing.T) {
		got, err := src.Get(ctx, widgets, "v1.2.0")
		if err != nil {
			t.Fatal(err)
		}
		sums, files := download(t, src, got)
		if err := port.VerifyFiles(sums, files); !errors.Is(err, port.ErrChecksum) {
			t.Fatalf("tamper: %v", err)
		}
		if !bytes.Equal(files["plugin.wasm"], []byte("wasm-1.2.0")) {
			t.Fatalf("redirect body %q", files["plugin.wasm"])
		}
		if srv.Seen(hostOf(srv.CDNURL())) == 0 {
			t.Fatal("download did not follow the redirect to the second host")
		}
	})

	t.Run("prefixes", func(t *testing.T) {
		plugins := port.Repo{Owner: "acme", Name: "plugins"}
		git := port.Repo{Owner: "acme", Name: "plugins", Path: "plugins/git"}
		k8s := port.Repo{Owner: "acme", Name: "plugins", Path: "plugins/kubernetes"}
		got, err := src.Latest(ctx, git)
		if err != nil || got.Tag != "plugins/git/v0.3.0" {
			t.Fatalf("git latest: %v %+v", err, got)
		}
		got, err = src.Latest(ctx, k8s)
		if err != nil || got.Tag != "plugins/kubernetes/v0.4.0" {
			t.Fatalf("k8s latest: %v %+v", err, got)
		}
		got, err = src.Latest(ctx, plugins)
		if err != nil || got.Tag != "v5.0.0" {
			t.Fatalf("root latest: %v %+v", err, got)
		}
		old, err := src.Get(ctx, git, "plugins/git/v0.1.0")
		if err != nil || old.Tag != "plugins/git/v0.1.0" {
			t.Fatalf("get old: %v %+v", err, old)
		}
		if _, err := src.Get(ctx, git, "v5.0.0"); err == nil {
			t.Fatal("root tag accepted for plugins/git")
		}
		if _, err := src.Get(ctx, git, "plugins/github/v9.0.0"); err == nil {
			t.Fatal("plugins/github accepted for plugins/git")
		}
		if _, err := src.Get(ctx, git, "nightly"); err == nil {
			t.Fatal("nightly accepted")
		}
	})

	t.Run("prerelease semver", func(t *testing.T) {
		got, err := src.Latest(ctx, port.Repo{Owner: "acme", Name: "pre"})
		if err != nil || got.Tag != "v1.3.0-rc.1" {
			t.Fatalf("pre: %v %+v", err, got)
		}
	})

	t.Run("ambiguous", func(t *testing.T) {
		_, err := src.Latest(ctx, port.Repo{Owner: "acme", Name: "ambiguous"})
		if !errors.Is(err, port.ErrAmbiguous) {
			t.Fatalf("got %v", err)
		}
		if _, err := src.Get(ctx, port.Repo{Owner: "acme", Name: "ambiguous"}, "v1.2.3+build.1"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("renamed id", func(t *testing.T) {
		_, err := src.Latest(ctx, port.Repo{Owner: "acme", Name: "taken"})
		if !errors.Is(err, port.ErrRepoID) || !strings.Contains(err.Error(), "555") || !strings.Contains(err.Error(), "100") {
			t.Fatalf("got %v", err)
		}
		_, err = src.Latest(ctx, port.Repo{Owner: "old", Name: "taken"})
		if !errors.Is(err, port.ErrRepoID) {
			t.Fatalf("redirected rename: %v", err)
		}
	})

	t.Run("rename keeps id", func(t *testing.T) {
		got, err := src.Latest(ctx, port.Repo{Owner: "old", Name: "widgets"})
		if err != nil || got.Tag != "v1.2.0" || got.RepoID != 42 {
			t.Fatalf("got %v %+v", err, got)
		}
	})

	t.Run("drafts only", func(t *testing.T) {
		_, err := src.Latest(ctx, port.Repo{Owner: "acme", Name: "drafts"})
		if !errors.Is(err, port.ErrNotFound) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("case of pin", func(t *testing.T) {
		folded := client(t, srv, map[string]int64{"ACME/widgets": 42}, 0)
		got, err := folded.Latest(ctx, widgets)
		if err != nil || got.Tag != "v1.2.0" {
			t.Fatalf("got %v %+v", err, got)
		}
	})

	t.Run("not pinned", func(t *testing.T) {
		bare := client(t, srv, map[string]int64{"acme/widgets": 42}, 0)
		_, err := bare.Latest(ctx, port.Repo{Owner: "acme", Name: "plugins"})
		if err == nil || !strings.Contains(err.Error(), "not pinned") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("missing repo", func(t *testing.T) {
		_, err := src.Latest(ctx, port.Repo{Owner: "acme", Name: "missing"})
		if !errors.Is(err, port.ErrNotFound) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("schemes and size", func(t *testing.T) {
		got, err := src.Get(ctx, widgets, "v0.9.0")
		if err != nil {
			t.Fatal(err)
		}
		byName := map[string]port.Asset{}
		for _, a := range got.Assets {
			byName[a.Name] = a
		}
		rc, err := src.Open(ctx, byName["ok.txt"])
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil || string(body) != "ok" {
			t.Fatalf("ok.txt: %v %q", err, body)
		}
		if _, err := src.Open(ctx, byName["loop.bin"]); err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Fatalf("loop: %v", err)
		}
		if _, err := src.Open(ctx, byName["http.bin"]); !errors.Is(err, port.ErrScheme) {
			t.Fatalf("http url: %v", err)
		}
		if _, err := src.Open(ctx, byName["plain.bin"]); !errors.Is(err, port.ErrScheme) {
			t.Fatalf("http redirect: %v", err)
		}
		capped := client(t, srv, nil, 32)
		if _, err := capped.Open(ctx, byName["big.bin"]); !errors.Is(err, port.ErrTooLarge) {
			t.Fatalf("cap: %v", err)
		}
	})

	t.Run("public download host", func(t *testing.T) {
		pub := &port.GitHub{BaseURL: "https://api.github.com", Client: srv.Client()}
		_, err := pub.Open(ctx, port.Asset{Name: "a.bin", Size: 1, URL: "https://127.0.0.1/a.bin"})
		if err == nil || !strings.Contains(err.Error(), "download host") || strings.Contains(err.Error(), "dial") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("bad name does not dial", func(t *testing.T) {
		before := srv.Seen("/repos/")
		_, err := src.Latest(ctx, port.Repo{Owner: "bad owner", Name: "widgets"})
		if err == nil {
			t.Fatal("accepted bad owner")
		}
		if srv.Seen("/repos/") != before {
			t.Fatal("invalid repo issued a request")
		}
	})

	t.Run("concurrent", func(t *testing.T) {
		var wg sync.WaitGroup
		errCh := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				got, err := src.Latest(context.Background(), widgets)
				if err != nil {
					errCh <- err
					return
				}
				if got.Tag != "v1.2.0" || got.RepoID != 42 {
					errCh <- fmt.Errorf("got %+v", got)
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Error(err)
		}
	})
}

func TestTooManyPages(t *testing.T) {
	t.Parallel()
	rels := make([]releases.ReleaseConfig, 21)
	for i := range rels {
		rels[i] = releases.ReleaseConfig{
			Tag:    fmt.Sprintf("v1.0.%d", i),
			Assets: []releases.AssetConfig{{Name: "a.txt", Body: []byte("x")}},
		}
	}
	srv, err := releases.New(releases.Config{
		PageSize: 1,
		Repos: []releases.RepoConfig{{
			Owner: "acme", Name: "pages", ID: 77, Releases: rels,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	src := client(t, srv, map[string]int64{"acme/pages": 77}, 0)
	_, err = src.Latest(context.Background(), port.Repo{Owner: "acme", Name: "pages"})
	if err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("got %v", err)
	}
}

func TestFakeRejectsBadCatalog(t *testing.T) {
	t.Parallel()
	one := []releases.ReleaseConfig{{
		Tag: "v1.0.0", Assets: []releases.AssetConfig{{Name: "a.txt", Body: []byte("x")}},
	}}
	tests := []releases.Config{
		{},
		{PageSize: -1, Repos: []releases.RepoConfig{{Owner: "acme", Name: "a", ID: 1, Releases: one}}},
		{Repos: []releases.RepoConfig{{Owner: "acme", Name: "a", ID: 0, Releases: one}}},
		{Repos: []releases.RepoConfig{
			{Owner: "acme", Name: "a", ID: 1, Releases: one},
			{Owner: "acme", Name: "a", ID: 2, Releases: one},
		}},
		{Repos: []releases.RepoConfig{{
			Owner: "acme", Name: "a", ID: 1,
			Releases: []releases.ReleaseConfig{
				{Tag: "v1.0.0", Assets: []releases.AssetConfig{{Name: "a.txt", Body: []byte("x")}}},
				{Tag: "v1.0.0", Assets: []releases.AssetConfig{{Name: "a.txt", Body: []byte("y")}}},
			},
		}}},
	}
	for i, cfg := range tests {
		if _, err := releases.New(cfg); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}

func newCatalog(t *testing.T) *releases.Server {
	t.Helper()
	asset := func(name, body string) releases.AssetConfig {
		return releases.AssetConfig{Name: name, Body: []byte(body)}
	}
	srv, err := releases.New(releases.Config{
		PageSize: 2,
		Repos: []releases.RepoConfig{
			{
				Owner: "acme", Name: "widgets", ID: 42,
				Aliases: []releases.Alias{{Owner: "old", Name: "widgets"}},
				Releases: []releases.ReleaseConfig{
					{Tag: "v9.9.9", Draft: true, Immutable: true, Assets: []releases.AssetConfig{asset("cvplugin.yaml", "draft")}},
					{
						Tag: "v0.9.0", Immutable: true,
						Assets: []releases.AssetConfig{
							asset("ok.txt", "ok"),
							{Name: "loop.bin", Body: []byte("loop"), Loop: true},
							{Name: "http.bin", Body: []byte("no"), DownloadURL: "http://127.0.0.1:1/nope"},
							{Name: "plain.bin", Body: []byte("no"), Location: "http://127.0.0.1:1/nope"},
							{Name: "big.bin", Body: bytes.Repeat([]byte("B"), 64)},
						},
					},
					{
						Tag: "v1.0.0", Immutable: true,
						Assets: []releases.AssetConfig{
							asset("cvplugin.yaml", "widgets-1.0.0"),
							asset("plugin.wasm", "wasm-1.0.0"),
							{Name: "partial.bin", Body: []byte("partial"), State: "starter"},
						},
					},
					{Tag: "v1.2.0-rc.1", Immutable: true, Assets: []releases.AssetConfig{asset("cvplugin.yaml", "rc")}},
					{
						Tag: "v1.2.0", Immutable: false,
						Assets: []releases.AssetConfig{
							asset("cvplugin.yaml", "widgets-1.2.0"),
							{Name: "plugin.wasm", Body: []byte("wasm-1.2.0"), Redirect: true},
							{Name: "tampered.txt", Body: []byte("tampered"), Sum: strings.Repeat("0", 64)},
						},
					},
				},
			},
			{
				Owner: "acme", Name: "plugins", ID: 7,
				Releases: []releases.ReleaseConfig{
					{Tag: "plugins/git/v0.1.0", Assets: []releases.AssetConfig{asset("a.txt", "1")}},
					{Tag: "plugins/kubernetes/v0.4.0", Assets: []releases.AssetConfig{asset("a.txt", "k")}},
					{Tag: "v5.0.0", Assets: []releases.AssetConfig{asset("a.txt", "5")}},
					{Tag: "plugins/github/v9.0.0", Assets: []releases.AssetConfig{asset("a.txt", "gh")}},
					{Tag: "plugins/git/v0.2.0", Assets: []releases.AssetConfig{asset("a.txt", "2")}},
					{Tag: "plugins/git/v0.3.0", Assets: []releases.AssetConfig{asset("a.txt", "3")}},
					{Tag: "nightly", Assets: []releases.AssetConfig{asset("a.txt", "n")}},
				},
			},
			{
				Owner: "acme", Name: "pre", ID: 8,
				Releases: []releases.ReleaseConfig{
					{Tag: "v1.0.0", Assets: []releases.AssetConfig{asset("a.txt", "p")}},
					{Tag: "v1.3.0-rc.1", Prerelease: true, Assets: []releases.AssetConfig{asset("a.txt", "rc")}},
				},
			},
			{
				Owner: "acme", Name: "ambiguous", ID: 9,
				Releases: []releases.ReleaseConfig{
					{Tag: "v1.2.3", Assets: []releases.AssetConfig{asset("a.txt", "a")}},
					{Tag: "v1.2.3+build.1", Assets: []releases.AssetConfig{asset("a.txt", "b")}},
				},
			},
			{
				Owner: "acme", Name: "taken", ID: 555,
				Aliases: []releases.Alias{{Owner: "old", Name: "taken"}},
				Releases: []releases.ReleaseConfig{
					{Tag: "v1.0.0", Assets: []releases.AssetConfig{asset("a.txt", "t")}},
				},
			},
			{
				Owner: "acme", Name: "drafts", ID: 10,
				Releases: []releases.ReleaseConfig{
					{Tag: "v1.0.0", Draft: true, Assets: []releases.AssetConfig{asset("a.txt", "d")}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv
}

func client(t *testing.T, srv *releases.Server, ids map[string]int64, max int64) *port.GitHub {
	t.Helper()
	if ids == nil {
		ids = map[string]int64{
			"acme/widgets":   42,
			"old/widgets":    42,
			"acme/plugins":   7,
			"acme/pre":       8,
			"acme/ambiguous": 9,
			"acme/taken":     100,
			"old/taken":      100,
			"acme/drafts":    10,
			"acme/missing":   11,
		}
	}
	return &port.GitHub{
		BaseURL:     srv.URL(),
		Client:      srv.Client(),
		ExpectedIDs: ids,
		MaxAsset:    max,
	}
}

func download(t *testing.T, src *port.GitHub, rel port.Release) ([]byte, map[string][]byte) {
	t.Helper()
	files := map[string][]byte{}
	var sums []byte
	for _, a := range rel.Assets {
		rc, err := src.Open(context.Background(), a)
		if err != nil {
			t.Fatalf("open %s: %v", a.Name, err)
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", a.Name, err)
		}
		if int64(len(body)) != a.Size {
			t.Fatalf("%s size %d want %d", a.Name, len(body), a.Size)
		}
		if a.Name == port.SumsName {
			sums = body
			continue
		}
		files[a.Name] = body
	}
	if sums == nil {
		t.Fatal("release has no SHA256SUMS")
	}
	return sums, files
}

func assetNames(rel port.Release) map[string]bool {
	names := map[string]bool{}
	for _, a := range rel.Assets {
		names[a.Name] = true
	}
	return names
}

func hostOf(raw string) string {
	raw = strings.TrimPrefix(raw, "https://")
	raw = strings.TrimPrefix(raw, "http://")
	if i := strings.IndexByte(raw, '/'); i >= 0 {
		raw = raw[:i]
	}
	return raw
}
