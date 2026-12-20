//go:build fakes

package toolsrc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	port "github.com/dlebee/credential-vault/core/ports/toolsrc"
)

func TestResolveKubernetes(t *testing.T) {
	t.Parallel()
	srv := mustKubernetes(t)
	r := port.Resolver{KubeBase: srv.URL, MinorLookback: 32}

	t.Run("range", func(t *testing.T) {
		locked := mustResolve(t, r, port.ToolSpec{Name: "kubectl", Range: ">=1.36 <1.40"}, "arm64")
		if locked.Version != "1.39.8" || locked.VerifiedBy != "dl.k8s.io" {
			t.Fatalf("%+v", locked)
		}
		if !strings.Contains(locked.URL, "/release/v1.39.8/bin/linux/arm64/kubectl") {
			t.Fatalf("url %s", locked.URL)
		}
		checkDownload(t, locked, []byte("k-1.39.8"))
	})

	t.Run("wildcard", func(t *testing.T) {
		locked := mustResolve(t, r, port.ToolSpec{Name: "kubectl", Range: "1.38.x"}, "arm64")
		if locked.Version != "1.38.4" {
			t.Fatalf("version %s", locked.Version)
		}
		checkDownload(t, locked, []byte("k-1.38.4"))
	})

	t.Run("bare checksum", func(t *testing.T) {
		locked := mustResolve(t, r, port.ToolSpec{Name: "kubectl", Range: "1.36.2"}, "arm64")
		if locked.Version != "1.36.2" {
			t.Fatalf("version %s", locked.Version)
		}
		checkDownload(t, locked, []byte("k-1.36.2"))
	})

	t.Run("arch", func(t *testing.T) {
		locked := mustResolve(t, r, port.ToolSpec{Name: "kubectl", Range: "1.39.8"}, "amd64")
		if !strings.Contains(locked.URL, "/linux/amd64/kubectl") {
			t.Fatalf("url %s", locked.URL)
		}
		checkDownload(t, locked, []byte("k-1.39.8-amd64"))
	})

	t.Run("wrong checksum", func(t *testing.T) {
		_, err := r.Resolve(context.Background(), port.ToolSpec{Name: "kubectl", Range: "1.41.0"}, "arm64")
		if !errors.Is(err, port.ErrChecksumMismatch) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("missing checksum", func(t *testing.T) {
		_, err := r.Resolve(context.Background(), port.ToolSpec{Name: "kubectl", Range: "1.42.0"}, "arm64")
		if !errors.Is(err, port.ErrChecksumMissing) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		_, err := r.Resolve(context.Background(), port.ToolSpec{Name: "kubectl", Range: "1.37.0"}, "arm64")
		if !errors.Is(err, port.ErrNotFound) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("versions are newest per minor", func(t *testing.T) {
		src := &port.Kubernetes{BaseURL: srv.URL, MinorLookback: 32}
		got, err := src.Versions(context.Background(), "kubectl")
		if err != nil {
			t.Fatal(err)
		}
		set := map[string]bool{}
		for _, v := range got {
			set[v] = true
		}
		for _, want := range []string{"1.36.2", "1.37.0", "1.38.4", "1.39.8", "1.40.1", "1.41.0", "1.42.0"} {
			if !set[want] {
				t.Fatalf("missing %s in %v", want, got)
			}
		}
		if set["1.38.0"] {
			t.Fatalf("older patch was listed: %v", got)
		}
		art, err := src.Locate(context.Background(), "kubectl", "1.38.0", "arm64")
		if err != nil {
			t.Fatal(err)
		}
		if art.Size != int64(len("k-1.38.0")) || art.VerifiedBy != "dl.k8s.io" {
			t.Fatalf("%+v", art)
		}
	})
}

func TestResolveGitHub(t *testing.T) {
	t.Parallel()
	sums := "*_checksums.txt"
	srv := mustGitHub(t, GitHubConfig{
		Owner:    "acme",
		Repo:     "mytool",
		PageSize: 2,
		Releases: []GitRelease{
			ghRel("v2.0.5", "g-2.0.5", ""),
			ghRel("v2.1.0", "g-2.1.0", ""),
			ghRel("v2.2.0", "g-2.2.0", "wrong"),
			ghRel("v2.2.1", "g-2.2.1", "missing"),
			ghRel("v2.4.3", "g-2.4.3", ""),
			ghRel("v2.9.0", "g-2.9.0", "draft"),
			ghRel("v3.0.0", "g-3.0.0", ""),
		},
	})
	r := port.Resolver{GitHubAPI: srv.URL, ChecksumPattern: sums}

	t.Run("caret", func(t *testing.T) {
		locked := mustResolve(t, r, port.ToolSpec{Name: "mytool", From: "github:acme/mytool", Range: "^2.1"}, "arm64")
		if locked.Version != "2.4.3" || locked.VerifiedBy != "github:acme/mytool" {
			t.Fatalf("%+v", locked)
		}
		if !strings.Contains(locked.URL, "/releases/download/v2.4.3/mytool_2.4.3_linux_arm64.tar.gz") {
			t.Fatalf("url %s", locked.URL)
		}
		checkDownload(t, locked, []byte("g-2.4.3"))
	})

	t.Run("wrong checksum", func(t *testing.T) {
		_, err := r.Resolve(context.Background(), port.ToolSpec{Name: "mytool", From: "github:acme/mytool", Range: "2.2.0"}, "arm64")
		if !errors.Is(err, port.ErrChecksumMismatch) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("missing checksum", func(t *testing.T) {
		_, err := r.Resolve(context.Background(), port.ToolSpec{Name: "mytool", From: "github:acme/mytool", Range: "2.2.1"}, "arm64")
		if !errors.Is(err, port.ErrChecksumMissing) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("draft is not a version", func(t *testing.T) {
		src := &port.GitHub{BaseURL: srv.URL, Owner: "acme", Repo: "mytool", ChecksumPattern: sums}
		got, err := src.Versions(context.Background(), "mytool")
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range got {
			if v == "2.9.0" {
				t.Fatalf("draft listed: %v", got)
			}
		}
	})
}

func TestResolvePyPI(t *testing.T) {
	t.Parallel()
	srv := mustPyPI(t)
	r := port.Resolver{PyPIBase: srv.URL}

	t.Run("tilde", func(t *testing.T) {
		locked := mustResolve(t, r, port.ToolSpec{Name: "democmd", From: "pypi:demo", Range: "~1.2"}, "arm64")
		if locked.Version != "1.2.5" || locked.VerifiedBy != "pypi:demo" {
			t.Fatalf("%+v", locked)
		}
		if !strings.Contains(locked.URL, "aarch64") {
			t.Fatalf("url %s", locked.URL)
		}
		checkDownload(t, locked, []byte("wheel-arm64"))
	})

	t.Run("amd64 wheel", func(t *testing.T) {
		locked := mustResolve(t, r, port.ToolSpec{Name: "demo", From: "pypi:demo", Range: "1.2.5"}, "amd64")
		if !strings.Contains(locked.URL, "x86_64") {
			t.Fatalf("url %s", locked.URL)
		}
		checkDownload(t, locked, []byte("wheel-amd64"))
	})

	t.Run("sdist", func(t *testing.T) {
		locked := mustResolve(t, r, port.ToolSpec{Name: "demo", From: "pypi:demo", Range: "1.4.x"}, "arm64")
		if locked.Version != "1.4.0" || !strings.Contains(locked.URL, "demo-1.4.0.tar.gz") {
			t.Fatalf("%+v", locked)
		}
		checkDownload(t, locked, []byte("sdist-1.4.0"))
	})

	t.Run("wrong checksum", func(t *testing.T) {
		_, err := r.Resolve(context.Background(), port.ToolSpec{Name: "demo", From: "pypi:demo", Range: "1.5.0"}, "arm64")
		if !errors.Is(err, port.ErrChecksumMismatch) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("missing checksum", func(t *testing.T) {
		_, err := r.Resolve(context.Background(), port.ToolSpec{Name: "demo", From: "pypi:demo", Range: "1.6.0"}, "arm64")
		if !errors.Is(err, port.ErrChecksumMissing) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("yanked skipped", func(t *testing.T) {
		src := &port.PyPI{BaseURL: srv.URL, Project: "demo"}
		got, err := src.Versions(context.Background(), "demo")
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range got {
			if v == "1.2.9" {
				t.Fatalf("yanked listed: %v", got)
			}
		}
	})
}

func TestResolvePinAndGuards(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hits.Add(1)
		return nil, errors.New("unexpected request " + r.URL.String())
	})}
	r := port.Resolver{Client: client}
	sum := strings.Repeat("cd", 32)
	locked, err := r.Resolve(context.Background(), port.ToolSpec{
		Name: "oldtool",
		Pin: &port.Pin{
			Version: "v3.4.1",
			URL:     "https://example.com/oldtool-3.4.1-linux-arm64.tar.gz",
			SHA256:  "sha256:" + sum,
		},
	}, "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Fatalf("pin made %d requests", hits.Load())
	}
	if locked.Version != "3.4.1" || locked.SHA256 != sum || locked.VerifiedBy != "pin" {
		t.Fatalf("%+v", locked)
	}

	guards := []struct {
		name string
		spec port.ToolSpec
		arch string
		ctx  context.Context
		want string
	}{
		{name: "both", spec: port.ToolSpec{Name: "kubectl", Range: "1.2.3", Pin: &port.Pin{Version: "1.2.3", URL: "https://example.com/a", SHA256: sum}}, arch: "arm64", want: "not both"},
		{name: "neither", spec: port.ToolSpec{Name: "kubectl"}, arch: "arm64", want: "required"},
		{name: "unknown", spec: port.ToolSpec{Name: "az", Range: ">=2.94 <3"}, arch: "arm64", want: "unknown source"},
		{name: "bad github", spec: port.ToolSpec{Name: "mytool", From: "github:acme", Range: "^1"}, arch: "arm64", want: "bad github"},
		{name: "bad arch", spec: port.ToolSpec{Name: "kubectl", Range: "1.2.3"}, arch: "../arm64", want: "arch"},
		{name: "bad pin hash", spec: port.ToolSpec{Name: "oldtool", Pin: &port.Pin{Version: "3.4.1", URL: "https://example.com/a", SHA256: "abcd"}}, arch: "arm64", want: "sha256"},
		{name: "bad name", spec: port.ToolSpec{Name: "has space", Range: "1"}, arch: "arm64", want: "tool name"},
	}
	for _, tt := range guards {
		t.Run(tt.name, func(t *testing.T) {
			ctx := tt.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			_, err := r.Resolve(ctx, tt.spec, tt.arch)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v", err)
			}
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.Resolve(ctx, port.ToolSpec{Name: "kubectl", Range: ">=1.36 <1.40"}, "arm64")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if _, err := (*port.Resolver)(nil).Resolve(context.Background(), port.ToolSpec{Name: "kubectl", Range: "1"}, "arm64"); err == nil {
		t.Fatal("nil resolver succeeded")
	}
}

func TestVerifierHook(t *testing.T) {
	t.Parallel()
	srv := mustKubernetes(t)
	ok := &stubVerifier{by: "sig:test-key"}
	r := port.Resolver{KubeBase: srv.URL, MinorLookback: 32, Verifier: ok}
	locked := mustResolve(t, r, port.ToolSpec{Name: "kubectl", Range: "1.39.8"}, "arm64")
	if !ok.called || locked.VerifiedBy != "sig:test-key" {
		t.Fatalf("called %v by %s", ok.called, locked.VerifiedBy)
	}

	bad := &stubVerifier{err: errors.New("signature missing")}
	r.Verifier = bad
	_, err := r.Resolve(context.Background(), port.ToolSpec{Name: "kubectl", Range: "1.39.8"}, "arm64")
	if err == nil || !strings.Contains(err.Error(), "signature missing") {
		t.Fatalf("got %v", err)
	}
}

func TestRedirectAndBadCatalog(t *testing.T) {
	t.Parallel()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/release/stable.txt", http.StatusFound)
	}))
	t.Cleanup(redir.Close)
	src := &port.Kubernetes{BaseURL: redir.URL, MinorLookback: 1}
	_, err := src.Versions(context.Background(), "kubectl")
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("got %v", err)
	}

	off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/acme/widget/releases" {
			w.Header().Set("Link", `<https://example.com/repos/acme/widget/releases?page=2>; rel="next"`)
			_, _ = io.WriteString(w, `[{"tag_name":"v1.0.0","assets":[]}]`)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(off.Close)
	gs := &port.GitHub{BaseURL: off.URL, Owner: "acme", Repo: "widget"}
	_, err = gs.Versions(context.Background(), "widget")
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("got %v", err)
	}

	bad, err := NewPyPI("demo", []PyDist{{Version: "nope", Filename: "demo-0.tar.gz", Body: []byte("x")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bad.Close)
	_, err = (&port.PyPI{BaseURL: bad.URL, Project: "demo"}).Versions(context.Background(), "demo")
	if err == nil {
		t.Fatal("expected unparsable pypi version to fail")
	}
}

func mustKubernetes(t *testing.T) *httptest.Server {
	t.Helper()
	srv, err := NewKubernetes([]KubeBinary{
		{Version: "v1.36.2", Arch: "arm64", Body: []byte("k-1.36.2"), BareSum: true},
		{Version: "1.37.0", Arch: "amd64", Body: []byte("k-1.37.0")},
		{Version: "1.38.0", Arch: "arm64", Body: []byte("k-1.38.0")},
		{Version: "1.38.4", Arch: "arm64", Body: []byte("k-1.38.4")},
		{Version: "1.39.8", Arch: "arm64", Body: []byte("k-1.39.8")},
		{Version: "1.39.8", Arch: "amd64", Body: []byte("k-1.39.8-amd64")},
		{Version: "1.40.1", Arch: "arm64", Body: []byte("k-1.40.1")},
		{Version: "1.41.0", Arch: "arm64", Body: []byte("k-1.41.0"), Sum: strings.Repeat("ab", 32)},
		{Version: "1.42.0", Arch: "arm64", Body: []byte("k-1.42.0"), MissingSum: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv
}

func mustGitHub(t *testing.T, cfg GitHubConfig) *httptest.Server {
	t.Helper()
	srv, err := NewGitHub(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv
}

func mustPyPI(t *testing.T) *httptest.Server {
	t.Helper()
	wheel := func(ver, filename, body string, yanked bool, sum string, noDigest bool) PyDist {
		return PyDist{Version: ver, Filename: filename, Body: []byte(body), Yanked: yanked, Sum: sum, NoDigest: noDigest, Type: "bdist_wheel"}
	}
	srv, err := NewPyPI("demo", []PyDist{
		wheel("1.2.0", "demo-1.2.0-py3-none-any.whl", "wheel-1.2.0", false, "", false),
		wheel("1.2.5", "demo-1.2.5-py3-none-any.whl", "wheel-pure", false, "", false),
		wheel("1.2.5", "demo-1.2.5-cp312-cp312-manylinux_2_28_aarch64.whl", "wheel-arm64", false, "", false),
		wheel("1.2.5", "demo-1.2.5-cp312-cp312-manylinux_2_28_x86_64.whl", "wheel-amd64", false, "", false),
		wheel("1.2.9", "demo-1.2.9-py3-none-any.whl", "yanked", true, "", false),
		wheel("1.3.0", "demo-1.3.0-py3-none-any.whl", "wheel-1.3.0", false, "", false),
		{Version: "1.4.0", Filename: "demo-1.4.0.tar.gz", Body: []byte("sdist-1.4.0"), Type: "sdist"},
		wheel("1.5.0", "demo-1.5.0-py3-none-any.whl", "bad", false, strings.Repeat("00", 32), false),
		wheel("1.6.0", "demo-1.6.0-py3-none-any.whl", "nodigest", false, "", true),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv
}

func ghRel(tag, body, kind string) GitRelease {
	ver := strings.TrimPrefix(tag, "v")
	rel := GitRelease{
		Tag:      tag,
		SumsName: "mytool_" + ver + "_checksums.txt",
		Assets: []GitAsset{{
			Name: "mytool_" + ver + "_linux_arm64.tar.gz",
			Body: []byte(body),
		}},
	}
	switch kind {
	case "wrong":
		rel.Assets[0].Sum = strings.Repeat("ab", 32)
	case "missing":
		rel.NoSums = true
	case "draft":
		rel.Draft = true
	}
	return rel
}

func mustResolve(t *testing.T, r port.Resolver, spec port.ToolSpec, arch string) port.Locked {
	t.Helper()
	locked, err := r.Resolve(context.Background(), spec, arch)
	if err != nil {
		t.Fatal(err)
	}
	return locked
}

func checkDownload(t *testing.T, locked port.Locked, want []byte) {
	t.Helper()
	resp, err := http.Get(locked.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, want) {
		t.Fatalf("body %q", body)
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != locked.SHA256 {
		t.Fatalf("sha256 %s, file %x", locked.SHA256, sum)
	}
	if locked.Name == "" || locked.URL == "" {
		t.Fatalf("%+v", locked)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type stubVerifier struct {
	by     string
	err    error
	called bool
}

func (s *stubVerifier) Verify(context.Context, port.Artifact) (string, error) {
	s.called = true
	return s.by, s.err
}
