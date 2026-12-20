package releases

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/spec/manifest"
)

func TestPlaceholderDigestIsTheSample(t *testing.T) {
	t.Parallel()
	const hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	doc := strings.ReplaceAll(minimalManifest("0.1.0", "", hex64), "sha256:"+hex64, PlaceholderDigest)
	if _, err := manifest.Parse([]byte(doc)); err != nil {
		t.Fatal(err)
	}
	dotted := strings.ReplaceAll(minimalManifest("0.1.0", "", hex64), "sha256:"+hex64, "sha256:...")
	if _, err := manifest.Parse([]byte(dotted)); err == nil {
		t.Fatal("three ascii dots were accepted as a digest")
	}
}

func TestLocalFolder(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := Repo{Owner: "acme", Name: "cv-hello"}
	wasm := []byte("hello-wasm")
	dir := writeManifestTree(t, "0.1.0", "", wasm)
	src := &LocalFolder{Dir: dir, RepoID: 99, Immutable: true}

	rel, err := src.Latest(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	if rel.Tag != "v0.1.0" || rel.RepoID != 99 || !rel.Immutable {
		t.Fatalf("%+v", rel)
	}
	got, err := src.Get(ctx, repo, "v0.1.0")
	if err != nil || got.Tag != rel.Tag {
		t.Fatalf("get: %v %+v", err, got)
	}
	if _, err := src.Get(ctx, repo, "v0.2.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong tag: %v", err)
	}
	if _, err := src.Latest(ctx, Repo{Owner: "other", Name: "cv-hello"}); err == nil {
		t.Fatal("wrong repository accepted")
	}
	names := map[string]Asset{}
	for _, a := range rel.Assets {
		names[a.Name] = a
	}
	for _, name := range []string{"cvplugin.yaml", "plugin.wasm", SumsName} {
		a, ok := names[name]
		if !ok {
			t.Fatalf("missing %s in %+v", name, rel.Assets)
		}
		rc, err := src.Open(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(body)) != a.Size {
			t.Fatalf("%s size %d want %d", name, len(body), a.Size)
		}
	}
	outside := filepath.Join(t.TempDir(), "plugin.wasm")
	if err := os.WriteFile(outside, wasm, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = src.Open(ctx, Asset{Name: "plugin.wasm", Size: int64(len(wasm)), URL: fileURL(outside)})
	if err == nil {
		t.Fatal("opened a file outside the folder")
	}
	if _, err := src.Open(ctx, Asset{Name: "../plugin.wasm", Size: 1, URL: "file:///etc/passwd"}); err == nil {
		t.Fatal("accepted a path name")
	}

	withPath := writeManifestTree(t, "0.2.0", "plugins/git", []byte("git-wasm"))
	pathRepo := Repo{Owner: "acme", Name: "cv-hello", Path: "plugins/git"}
	rel, err = (&LocalFolder{Dir: withPath}).Latest(ctx, pathRepo)
	if err != nil {
		t.Fatal(err)
	}
	if rel.Tag != "plugins/git/v0.2.0" || rel.Immutable || rel.RepoID != 0 {
		t.Fatalf("%+v", rel)
	}
	if _, err := (&LocalFolder{Dir: withPath}).Latest(ctx, repo); err == nil || !strings.Contains(err.Error(), "path") {
		t.Fatalf("path mismatch: %v", err)
	}
}

func TestLocalFolderRejectsPlaceholder(t *testing.T) {
	t.Parallel()
	const hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	doc := strings.ReplaceAll(minimalManifest("0.1.0", "", hex64), "sha256:"+hex64, PlaceholderDigest)
	// The checksum of the manifest is real. The digest inside it is the sample placeholder.
	dir := writeTree(t, map[string][]byte{
		"cvplugin.yaml": []byte(doc),
		"plugin.wasm":   []byte("wasm"),
	})
	err := VerifyDir(dir)
	if !errors.Is(err, ErrPlaceholder) {
		t.Fatalf("verify: %v", err)
	}
	_, err = (&LocalFolder{Dir: dir}).Latest(context.Background(), Repo{Owner: "acme", Name: "cv-hello"})
	if !errors.Is(err, ErrPlaceholder) {
		t.Fatalf("latest: %v", err)
	}
}

func TestLocalFolderBadManifest(t *testing.T) {
	t.Parallel()
	dir := writeTree(t, map[string][]byte{
		"cvplugin.yaml": []byte("not: a manifest\n"),
		"plugin.wasm":   []byte("wasm"),
	})
	if err := VerifyDir(dir); err != nil {
		t.Fatal(err)
	}
	_, err := (&LocalFolder{Dir: dir}).Latest(context.Background(), Repo{Owner: "acme", Name: "cv-hello"})
	if err == nil || !strings.Contains(err.Error(), "cvplugin.yaml") {
		t.Fatalf("got %v", err)
	}
}

func minimalManifest(version, path, hex64 string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `manifest: 1
id: hello
name: Hello
version: %q
protocol: cv.plugin.v1
author: Acme
repository: github.com/acme/cv-hello
`, version)
	if path != "" {
		fmt.Fprintf(&b, "path: %s\n", path)
	}
	fmt.Fprintf(&b, "assets:\n  plugin.wasm: \"sha256:%s\"\n", hex64)
	return b.String()
}

func writeManifestTree(t *testing.T, version, path string, wasm []byte) string {
	t.Helper()
	sum := sha256.Sum256(wasm)
	doc := minimalManifest(version, path, hex.EncodeToString(sum[:]))
	return writeTree(t, map[string][]byte{
		"cvplugin.yaml": []byte(doc),
		"plugin.wasm":   wasm,
	})
}

func TestCountingBody(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
		max  int64
		want int64
		err  error
	}{
		{name: "exact", body: "hello", max: 5, want: 5},
		{name: "unknown size", body: "hello", max: 5, want: -1},
		{name: "short", body: "hi", max: 10, want: 5, err: errSize},
		{name: "over published", body: "hello world", max: 100, want: 4, err: errSize},
		{name: "over cap", body: "hello world", max: 4, want: -1, err: ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rc := &countingBody{rc: io.NopCloser(bytes.NewReader([]byte(tt.body))), max: tt.max, want: tt.want}
			buf, err := io.ReadAll(rc)
			if tt.err == nil {
				if err != nil {
					t.Fatal(err)
				}
				if string(buf) != tt.body {
					t.Fatalf("body %q", buf)
				}
				return
			}
			if tt.err == ErrTooLarge && !errors.Is(err, ErrTooLarge) {
				t.Fatalf("got %v", err)
			}
			if tt.err == errSize && (err == nil || !strings.Contains(err.Error(), "published")) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

var errSize = errors.New("size")

func TestVetURL(t *testing.T) {
	t.Parallel()
	pub := mustURL(t, "https://api.github.com")
	fake := mustURL(t, "https://127.0.0.1:8443")
	tests := []struct {
		name     string
		raw      string
		download bool
		base     string
		want     string
	}{
		{name: "github asset", raw: "https://github.com/acme/widgets/releases/download/v1/a.bin", download: true, base: "pub"},
		{name: "objects", raw: "https://objects.githubusercontent.com/a", download: true, base: "pub"},
		{name: "release assets", raw: "https://release-assets.githubusercontent.com/a", download: true, base: "pub"},
		{name: "codeload", raw: "https://codeload.github.com/a", download: true, base: "pub"},
		{name: "api asset", raw: "https://api.github.com/repos/a", download: true, base: "pub"},
		{name: "other public", raw: "https://127.0.0.1/a.bin", download: true, base: "pub", want: "download host"},
		{name: "github odd port", raw: "https://github.com:444/a.bin", download: true, base: "pub", want: "download host"},
		{name: "http", raw: "http://github.com/a", download: true, base: "pub", want: "scheme"},
		{name: "userinfo", raw: "https://user:pass@github.com/a", download: true, base: "pub", want: "userinfo"},
		{name: "fake host", raw: "https://127.0.0.1:9/a.bin", download: true, base: "fake"},
		{name: "fake http", raw: "http://127.0.0.1:9/a.bin", download: true, base: "fake", want: "scheme"},
		{name: "api same host", raw: "https://api.github.com/repos/acme/widgets/releases?page=2", download: false, base: "pub"},
		{name: "api other host", raw: "https://github.com/acme/widgets", download: false, base: "pub", want: "refused"},
		{name: "fake api same", raw: "https://127.0.0.1:8443/repos/a?page=2", download: false, base: "fake"},
		{name: "fake api other", raw: "https://127.0.0.1:9/repos/a", download: false, base: "fake", want: "refused"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			base := pub
			if tt.base == "fake" {
				base = fake
			}
			u := mustURL(t, tt.raw)
			err := vetURL(u, tt.download, base)
			if tt.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v", err)
			}
			if tt.want == "scheme" && !errors.Is(err, ErrScheme) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
