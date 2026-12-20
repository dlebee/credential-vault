//go:build fakes

package resolver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	fakets "github.com/dlebee/credential-vault/core/fakes/toolsrc"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/spec/manifest"
)

func TestResolveRanges(t *testing.T) {
	t.Parallel()
	opts := newSources(t)
	m := manifestOf("bundle", "0.3.0", map[string]manifest.Tool{
		"kubectl": {Version: ">=1.36 <1.40"},
		"mytool":  {Version: "^2.1", From: "github:acme/mytool"},
		"demo":    {Version: "~1.2", From: "pypi:demo"},
	})
	lock, err := Resolve(deadline(t), m, "arm64", opts)
	if err != nil {
		t.Fatal(err)
	}
	if lock.Plugin != "bundle" || lock.Version != "0.3.0" || lock.Arch != "arm64" {
		t.Fatalf("%+v", lock)
	}
	if joinNames(lock.Tools) != "demo,kubectl,mytool" {
		t.Fatalf("tools %s", joinNames(lock.Tools))
	}
	byName := index(lock.Tools)
	demo := byName["demo"]
	if demo.Version != "1.2.5" || demo.VerifiedBy != "pypi:demo" || demo.Range != "~1.2" || demo.Size != int64(len("wheel-1.2.5")) {
		t.Fatalf("%+v", demo)
	}
	if !strings.Contains(demo.URL, opts.Sources.PyPIBase) {
		t.Fatalf("url %s", demo.URL)
	}
	kube := byName["kubectl"]
	if kube.Version != "1.39.8" || kube.VerifiedBy != "dl.k8s.io" || kube.SHA256 != digest([]byte("k-1.39.8")) || kube.Size != int64(len("k-1.39.8")) {
		t.Fatalf("%+v", kube)
	}
	if strings.Contains(kube.Version, "1.40") || !strings.Contains(kube.URL, "/linux/arm64/kubectl") {
		t.Fatalf("%+v", kube)
	}
	my := byName["mytool"]
	if my.Version != "2.4.3" || my.VerifiedBy != "github:acme/mytool" || my.Size != int64(len("g-2.4.3")) {
		t.Fatalf("%+v", my)
	}
	if !strings.Contains(my.URL, "/releases/download/v2.4.3/mytool_2.4.3_linux_arm64.tar.gz") {
		t.Fatalf("url %s", my.URL)
	}

	amd, err := Resolve(deadline(t), manifestOf("kubernetes", "0.2.0", map[string]manifest.Tool{
		"kubectl": {Version: "1.39.8"},
	}), "amd64", opts)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(amd.Tools[0].URL, "/linux/amd64/kubectl") || amd.Tools[0].SHA256 != digest([]byte("k-1.39.8-amd64")) {
		t.Fatalf("%+v", amd.Tools[0])
	}
}

func TestResolvePin(t *testing.T) {
	t.Parallel()
	body := []byte("oldtool-bytes")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	m := manifestOf("old", "1.0.0", map[string]manifest.Tool{
		"oldtool": {Version: "3.4.1", URL: srv.URL + "/oldtool", SHA256: digest(body)},
	})
	lock, err := Resolve(deadline(t), m, "arm64", deadSources())
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Fatalf("pin resolve made %d requests", hits.Load())
	}
	got := lock.Tools[0]
	if got.Version != "3.4.1" || got.SHA256 != digest(body) || got.VerifiedBy != "pin" || got.Range != "3.4.1" || got.Size != 0 {
		t.Fatalf("%+v", got)
	}
	dst := filepath.Join(t.TempDir(), "oldtool")
	if err := Fetch(context.Background(), got, dst); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("fetch hits %d", hits.Load())
	}
	file, err := os.ReadFile(dst)
	if err != nil || string(file) != string(body) {
		t.Fatalf("%q %v", file, err)
	}
}

func TestResolveOptional(t *testing.T) {
	t.Parallel()
	opts := newSources(t)
	m := manifestOf("azure-cli", "0.1.0", map[string]manifest.Tool{
		"kubectl": {Version: "1.39.8"},
		"mytool": {
			Version: "2.4.3", From: "github:acme/mytool", Optional: true,
			Description: "added from the tab", Suggest: "kubernetes",
		},
	})
	without, err := Resolve(deadline(t), m, "arm64", opts)
	if err != nil {
		t.Fatal(err)
	}
	if joinNames(without.Tools) != "kubectl" {
		t.Fatalf("tools %s", joinNames(without.Tools))
	}
	withFalse := opts
	withFalse.IncludeOptional = map[string]bool{"mytool": false}
	skipped, err := Resolve(deadline(t), m, "arm64", withFalse)
	if err != nil {
		t.Fatal(err)
	}
	if joinNames(skipped.Tools) != "kubectl" {
		t.Fatalf("tools %s", joinNames(skipped.Tools))
	}
	opts.IncludeOptional = map[string]bool{"mytool": true}
	with, err := Resolve(deadline(t), m, "arm64", opts)
	if err != nil {
		t.Fatal(err)
	}
	if joinNames(with.Tools) != "kubectl,mytool" {
		t.Fatalf("tools %s", joinNames(with.Tools))
	}
	if !with.Tools[1].Optional || with.Tools[1].Version != "2.4.3" {
		t.Fatalf("%+v", with.Tools[1])
	}
}

func TestResolveMissingChecksum(t *testing.T) {
	t.Parallel()
	opts := newSources(t)
	m := manifestOf("kubernetes", "0.2.0", map[string]manifest.Tool{
		"kubectl": {Version: "1.41.0"},
	})
	_, err := Resolve(deadline(t), m, "arm64", opts)
	if !errors.Is(err, toolsrc.ErrChecksumMissing) {
		t.Fatalf("got %v", err)
	}
}

func TestFetchWrongChecksum(t *testing.T) {
	t.Parallel()
	opts := newSources(t)
	m := manifestOf("kubernetes", "0.2.0", map[string]manifest.Tool{
		"kubectl": {Version: "1.39.8"},
	})
	lock, err := Resolve(deadline(t), m, "arm64", opts)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dst := filepath.Join(dir, "kubectl")
	if err := os.WriteFile(dst, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	tampered := lock.Tools[0]
	tampered.SHA256 = flip(tampered.SHA256)
	err = Fetch(context.Background(), tampered, dst)
	if !errors.Is(err, toolsrc.ErrChecksumMismatch) {
		t.Fatalf("got %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "keep" {
		t.Fatalf("dst %q %v", got, err)
	}
	if leftovers(t, dir) {
		t.Fatal("temp file left behind")
	}
	wrongSize := lock.Tools[0]
	wrongSize.Size++
	err = Fetch(context.Background(), wrongSize, dst)
	if !errors.Is(err, ErrSize) {
		t.Fatalf("size: %v", err)
	}
	got, err = os.ReadFile(dst)
	if err != nil || string(got) != "keep" {
		t.Fatalf("dst after size %q %v", got, err)
	}

	if err := Fetch(context.Background(), lock.Tools[0], dst); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(dst)
	if err != nil || string(got) != "k-1.39.8" {
		t.Fatalf("installed %q %v", got, err)
	}
}

func TestMergeAndDiffFromSources(t *testing.T) {
	t.Parallel()
	opts := newSources(t)
	kTight := manifestOf("kubernetes", "0.2.0", map[string]manifest.Tool{
		"kubectl": {Version: ">=1.36 <1.40"},
	})
	kWide := manifestOf("buddy", "0.1.0", map[string]manifest.Tool{
		"kubectl": {Version: ">=1.38 <1.41"},
	})
	tight, err := Resolve(deadline(t), kTight, "arm64", opts)
	if err != nil {
		t.Fatal(err)
	}
	wide, err := Resolve(deadline(t), kWide, "arm64", opts)
	if err != nil {
		t.Fatal(err)
	}
	if tight.Tools[0].Version != "1.39.8" || wide.Tools[0].Version != "1.40.1" {
		t.Fatalf("tight %s wide %s", tight.Tools[0].Version, wide.Tools[0].Version)
	}
	shared, err := MergeVault([]Lock{tight, wide})
	if err != nil {
		t.Fatal(err)
	}
	if len(shared.Tools) != 1 || shared.Tools[0].Version != "1.39.8" || shared.Tools[0].SHA256 != tight.Tools[0].SHA256 {
		t.Fatalf("%+v", shared.Tools)
	}
	if strings.Join(pluginIDs(shared.Tools[0]), ",") != "buddy,kubernetes" {
		t.Fatalf("needed %v", pluginIDs(shared.Tools[0]))
	}

	exactOld := manifestOf("kubernetes", "0.1.0", map[string]manifest.Tool{
		"kubectl": {Version: "1.38.4"},
	})
	old, err := Resolve(deadline(t), exactOld, "arm64", opts)
	if err != nil {
		t.Fatal(err)
	}
	updated := manifestOf("kubernetes", "0.2.0", map[string]manifest.Tool{
		"kubectl": {Version: ">=1.36 <1.40"},
		"mytool":  {Version: "^2.1", From: "github:acme/mytool"},
	})
	next, err := Resolve(deadline(t), updated, "arm64", opts)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Diff(old, next)
	if err != nil {
		t.Fatal(err)
	}
	if !d.AsksForNewTools() || joinNames(d.Added) != "mytool" || len(d.Removed) != 0 || len(d.Changed) != 1 {
		t.Fatalf("added %v removed %v changed %d asks %v", joinNames(d.Added), joinNames(d.Removed), len(d.Changed), d.AsksForNewTools())
	}
	if d.Changed[0].Old.Version != "1.38.4" || d.Changed[0].New.Version != "1.39.8" {
		t.Fatalf("%+v", d.Changed[0])
	}

	left := manifestOf("left", "0.1.0", map[string]manifest.Tool{
		"kubectl": {Version: "1.38.4"},
	})
	right := manifestOf("right", "0.1.0", map[string]manifest.Tool{
		"kubectl": {Version: "1.40.1"},
	})
	lck, err := Resolve(deadline(t), left, "arm64", opts)
	if err != nil {
		t.Fatal(err)
	}
	rck, err := Resolve(deadline(t), right, "arm64", opts)
	if err != nil {
		t.Fatal(err)
	}
	_, err = MergeVault([]Lock{lck, rck})
	var ce *ConflictError
	if !errors.As(err, &ce) || ce.Reason != ConflictRange || ce.Tool != "kubectl" {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(err.Error(), "left") || !strings.Contains(err.Error(), "1.38.4") || !strings.Contains(err.Error(), "right") || !strings.Contains(err.Error(), "1.40.1") {
		t.Fatal(err)
	}
}

func TestResolveGuards(t *testing.T) {
	t.Parallel()
	opts := deadSources()
	base := manifestOf("git", "0.1.0", map[string]manifest.Tool{
		"git": {Version: ">=2.45 <3"},
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cases := []struct {
		name string
		m    *manifest.Manifest
		arch string
		opts Options
		ctx  context.Context
		want string
	}{
		{name: "nil manifest", arch: "arm64", opts: opts, want: "nil manifest"},
		{name: "nil context", m: base, arch: "arm64", opts: opts, ctx: nil, want: "nil context"},
		{name: "cancelled", m: base, arch: "arm64", opts: opts, ctx: ctx, want: "canceled"},
		{name: "empty arch", m: base, opts: opts, want: "arch"},
		{name: "bad arch", m: base, arch: "../arm64", opts: opts, want: "arch"},
		{name: "pin missing sha", m: manifestOf("old", "1.0.0", map[string]manifest.Tool{
			"oldtool": {Version: "3.4.1", URL: "https://example.com/oldtool"},
		}), arch: "arm64", opts: opts, want: "sha256"},
		{name: "pin missing url", m: manifestOf("old", "1.0.0", map[string]manifest.Tool{
			"oldtool": {Version: "3.4.1", SHA256: sumA},
		}), arch: "arm64", opts: opts, want: "url"},
		{name: "from and url", m: manifestOf("old", "1.0.0", map[string]manifest.Tool{
			"oldtool": {Version: "3.4.1", From: "github:acme/oldtool", URL: "https://example.com/a", SHA256: sumA},
		}), arch: "arm64", opts: opts, want: "not both"},
		{name: "unknown optional", m: base, arch: "arm64", opts: Options{Sources: opts.Sources, IncludeOptional: map[string]bool{"nope": true}}, want: "no tool"},
		{name: "required listed as optional", m: base, arch: "arm64", opts: Options{Sources: opts.Sources, IncludeOptional: map[string]bool{"git": true}}, want: "not optional"},
		{name: "no tools", m: manifestOf("shell", "0.1.0", nil), arch: "arm64", opts: opts},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := tt.ctx
			if tt.name != "nil context" && c == nil {
				c = context.Background()
			}
			lock, err := Resolve(c, tt.m, tt.arch, tt.opts)
			if tt.want == "" {
				if err != nil || len(lock.Tools) != 0 || lock.Plugin != "shell" {
					t.Fatalf("%+v %v", lock, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func newSources(t *testing.T) Options {
	t.Helper()
	kube, err := fakets.NewKubernetes([]fakets.KubeBinary{
		{Version: "1.36.2", Arch: "arm64", Body: []byte("k-1.36.2")},
		{Version: "1.38.4", Arch: "arm64", Body: []byte("k-1.38.4")},
		{Version: "1.39.8", Arch: "arm64", Body: []byte("k-1.39.8")},
		{Version: "1.39.8", Arch: "amd64", Body: []byte("k-1.39.8-amd64")},
		{Version: "1.40.1", Arch: "arm64", Body: []byte("k-1.40.1")},
		{Version: "1.41.0", Arch: "arm64", Body: []byte("k-1.41.0"), MissingSum: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kube.Close)
	gh, err := fakets.NewGitHub(fakets.GitHubConfig{
		Owner: "acme", Repo: "mytool",
		Releases: []fakets.GitRelease{
			ghRel("v2.1.0", "g-2.1.0"),
			ghRel("v2.4.3", "g-2.4.3"),
			ghRel("v3.0.0", "g-3.0.0"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gh.Close)
	py, err := fakets.NewPyPI("demo", []fakets.PyDist{
		{Version: "1.2.3", Filename: "demo-1.2.3-py3-none-any.whl", Body: []byte("wheel-1.2.3")},
		{Version: "1.2.5", Filename: "demo-1.2.5-py3-none-any.whl", Body: []byte("wheel-1.2.5")},
		{Version: "1.3.0", Filename: "demo-1.3.0-py3-none-any.whl", Body: []byte("wheel-1.3.0")},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(py.Close)
	return Options{Sources: &toolsrc.Resolver{
		KubeBase:      kube.URL,
		GitHubAPI:     gh.URL,
		PyPIBase:      py.URL,
		MinorLookback: 32,
	}}
}

func ghRel(tag, body string) fakets.GitRelease {
	ver := strings.TrimPrefix(tag, "v")
	return fakets.GitRelease{
		Tag: tag,
		Assets: []fakets.GitAsset{{
			Name: "mytool_" + ver + "_linux_arm64.tar.gz",
			Body: []byte(body),
		}},
	}
}

func deadSources() Options {
	return Options{Sources: &toolsrc.Resolver{
		KubeBase:  "http://127.0.0.1:1",
		GitHubAPI: "http://127.0.0.1:1",
		PyPIBase:  "http://127.0.0.1:1",
	}}
}

func manifestOf(id, version string, tools map[string]manifest.Tool) *manifest.Manifest {
	return &manifest.Manifest{ID: id, Version: version, Tools: tools}
}

func deadline(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func index(tools []Locked) map[string]Locked {
	out := make(map[string]Locked, len(tools))
	for _, tool := range tools {
		out[tool.Name] = tool
	}
	return out
}

func joinNames(tools []Locked) string {
	return strings.Join(namesOf(tools), ",")
}
