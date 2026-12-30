//go:build fakes && ghrelease

package itest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/releases"
)

// The release-install tier installs every official plugin from its
// published GitHub release instead of a local folder. Everything else is
// the normal harness: scripted Touch ID, software sealer, fake VM, fake
// tool sites. See "Release install" in README.md.
//
// Environment:
//
//	CV_RELEASE_REPO     owner/name to read releases from (default dlebee/credential-vault)
//	CV_RELEASE_REPO_ID  numeric id to pin for CV_RELEASE_REPO (looked up when unset)
//	CV_RELEASE_TAGS     id=tag,... to install those tags instead of the latest
//	CV_RELEASE_REQUIRE  1 fails a plugin with no release instead of skipping it
//	GITHUB_TOKEN        sent to api.github.com only, for the rate limit

// officialRepoID is the numeric id of github.com/dlebee/credential-vault.
// The releases port refuses a repository whose id is not pinned.
const officialRepoID int64 = 1501389013

// officialIDs is core/bridge OfficialCatalog, in install order.
var officialIDs = []string{"kubernetes", "azure-cli", "github-cli", "git", "digitalocean", "linode", "wrangler", "ssh", "kevaso", "kevaso-admin"}

// officialViewText is a control each signed-out tab shows right after
// install: the first-step button of that plugin. Kevaso Admin has none
// until the vault holds an SSH key, so its tab says to add one.
var officialViewText = map[string]string{
	"kubernetes":   `"add-clusters"`,
	"azure-cli":    `"azure-sign-in"`,
	"github-cli":   `"github-sign-in"`,
	"git":          `"add-host-btn"`,
	"digitalocean": `"do-sign-in"`,
	"linode":       `"linode-signin"`,
	"wrangler":     `"wrangler-sign-in"`,
	"ssh":          `"ssh-bring-open"`,
	"kevaso":       `"kevaso-sign-in"`,
	"kevaso-admin": `Kevaso Admin signs in over SSH`,
}

// The plugins under test come from their releases, so TestMain does not
// build them. Host daemons are built only where the release's linux
// daemons cannot run (macOS), as the fallback.
func init() {
	buildPluginDists = false
	run, _ := releaseDaemonsRunnable()
	buildHostDaemons = !run
}

// TestReleaseInstallGitHub installs the official plugins from real GitHub
// releases over HTTPS.
func TestReleaseInstallGitHub(t *testing.T) {
	cfg, err := releaseConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	base, err := realTransport()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(base.CloseIdleConnections)
	var rt http.RoundTripper = base
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
		rt = &apiAuth{base: base, host: "api.github.com", token: tok}
		t.Log("GITHUB_TOKEN set: sent to api.github.com only")
	}
	if cfg.repoID == 0 {
		id, err := lookupRepoID(rt, cfg.owner, cfg.name)
		if err != nil {
			t.Fatalf("look up the id of %s/%s: %v (set CV_RELEASE_REPO_ID)", cfg.owner, cfg.name, err)
		}
		t.Logf("%s/%s has id %d (looked up, not pinned)", cfg.owner, cfg.name, id)
		cfg.repoID = id
	}
	cfg.source = func(rt2 http.RoundTripper) releases.Source {
		return &releases.GitHub{
			Client:      &http.Client{Transport: rt2, Timeout: 5 * time.Minute},
			ExpectedIDs: map[string]int64{cfg.owner + "/" + cfg.name: cfg.repoID},
		}
	}
	cfg.transport = rt
	runReleaseInstall(t, cfg)
}

// TestReleaseInstallFakeGitHub runs the same path against a local fake of
// the GitHub releases API that serves this checkout's `make dist` folders.
// It proves the test code before any release exists.
func TestReleaseInstallFakeGitHub(t *testing.T) {
	requireBuild(t)
	const fakeID int64 = 42
	srv, err := fakeOfficialReleases(t, fakeID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	client := srv.Client()
	tr := client.Transport.(*http.Transport)
	t.Cleanup(tr.CloseIdleConnections)
	cfg := releaseConfig{
		owner: "dlebee", name: "credential-vault", repoID: fakeID,
		tags: map[string]string{}, require: true,
		transport: tr,
		source: func(rt http.RoundTripper) releases.Source {
			return &releases.GitHub{
				BaseURL:     srv.URL(),
				Client:      &http.Client{Transport: rt},
				ExpectedIDs: map[string]int64{"dlebee/credential-vault": fakeID},
			}
		},
	}
	runReleaseInstall(t, cfg)
	if n := srv.Seen("/plugin.wasm"); n == 0 {
		t.Fatal("fake server saw no plugin.wasm download")
	}
}

type releaseConfig struct {
	owner, name string
	repoID      int64
	tags        map[string]string
	require     bool
	transport   http.RoundTripper
	// source builds a releases.Source over the given transport, so the
	// tamper check can wrap the same transport the installs use.
	source func(http.RoundTripper) releases.Source
}

func releaseConfigFromEnv() (releaseConfig, error) {
	cfg := releaseConfig{owner: "dlebee", name: "credential-vault", tags: map[string]string{}}
	if repo := strings.TrimSpace(os.Getenv("CV_RELEASE_REPO")); repo != "" {
		owner, name, ok := strings.Cut(strings.TrimPrefix(repo, "github.com/"), "/")
		if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
			return cfg, fmt.Errorf("CV_RELEASE_REPO %q: want owner/name", repo)
		}
		cfg.owner, cfg.name = owner, name
	}
	if strings.EqualFold(cfg.owner+"/"+cfg.name, "dlebee/credential-vault") {
		cfg.repoID = officialRepoID
	}
	if raw := strings.TrimSpace(os.Getenv("CV_RELEASE_REPO_ID")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			return cfg, fmt.Errorf("CV_RELEASE_REPO_ID %q: want a positive number", raw)
		}
		cfg.repoID = id
	}
	for _, pair := range strings.FieldsFunc(os.Getenv("CV_RELEASE_TAGS"), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		id, tag, ok := strings.Cut(pair, "=")
		id, tag = strings.TrimSpace(id), strings.TrimSpace(tag)
		if !ok || id == "" || tag == "" {
			return cfg, fmt.Errorf("CV_RELEASE_TAGS entry %q: want id=tag", pair)
		}
		if _, known := officialViewText[id]; !known {
			return cfg, fmt.Errorf("CV_RELEASE_TAGS: %s is not an official plugin id", id)
		}
		cfg.tags[id] = tag
	}
	cfg.require = os.Getenv("CV_RELEASE_REQUIRE") == "1"
	return cfg, nil
}

func (c releaseConfig) repo(id string) releases.Repo {
	return releases.Repo{Owner: c.owner, Name: c.name, Path: "plugins/" + id}
}

// runReleaseInstall resolves each plugin's release, checks that a
// tampered download is refused, then installs every plugin into one vault
// with scripted Touch ID and checks its daemons and tab.
func runReleaseInstall(t *testing.T, cfg releaseConfig) {
	h := NewHarness(t)
	ctx := context.Background()
	clean := cfg.source(cfg.transport)

	// Which plugins have a release, and at which tag.
	tags := map[string]string{}
	var missing []string
	for _, id := range officialIDs {
		var (
			rel releases.Release
			err error
		)
		if tag := cfg.tags[id]; tag != "" {
			rel, err = clean.Get(ctx, cfg.repo(id), tag)
		} else {
			rel, err = clean.Latest(ctx, cfg.repo(id))
		}
		switch {
		case errors.Is(err, releases.ErrNotFound):
			missing = append(missing, id)
		case err != nil:
			t.Fatalf("%s: read release from %s/%s: %v", id, cfg.owner, cfg.name, err)
		default:
			tags[id] = rel.Tag
			t.Logf("%s: release %s (immutable %v, %d assets)", id, rel.Tag, rel.Immutable, len(rel.Assets))
		}
	}
	if len(missing) > 0 {
		msg := fmt.Sprintf("no release in %s/%s for: %s", cfg.owner, cfg.name, strings.Join(missing, ", "))
		if cfg.require {
			t.Fatal(msg + " (CV_RELEASE_REQUIRE=1)")
		}
		t.Log(msg + ": those plugins are skipped")
	}
	if len(tags) == 0 {
		t.Skipf("no official plugin release in %s/%s yet", cfg.owner, cfg.name)
	}

	release, why := releaseDaemonsRunnable()
	h.UseReleaseDaemons(release)
	if release {
		t.Logf("daemons: running the release's own linux-%s daemon bytes", runtime.GOARCH)
	} else {
		t.Logf("daemons: FALLBACK to host-built daemons (DaemonFile): %s. "+
			"The release daemons are still downloaded and verified, not executed.", why)
	}

	h.CreateAndUnlock()

	// A flipped byte in plugin.wasm must be refused by SHA256SUMS before
	// anything is written.
	t.Run("tampered", func(t *testing.T) {
		prev := h.T
		h.T = t
		defer func() { h.T = prev }()
		id := ""
		for _, cand := range officialIDs {
			if tags[cand] != "" {
				id = cand
				break
			}
		}
		tamper := &flipTransport{base: cfg.transport, suffix: "/" + tags[id] + "/plugin.wasm"}
		src := installer.Source{Repo: cfg.repo(id), Client: cfg.source(tamper), Tag: tags[id]}
		_, err := h.Engine.Plan(ctx, src, "prod", nil)
		if errors.Is(err, installer.ErrMutable) {
			// The installer refuses a mutable release before downloading it.
			t.Fatalf("%s %s: %v: turn on immutable releases for %s/%s and publish again", id, tags[id], err, cfg.owner, cfg.name)
		}
		if tamper.flipped() == 0 {
			t.Fatalf("%s: the tamper transport never saw plugin.wasm (err %v)", id, err)
		}
		if !errors.Is(err, releases.ErrChecksum) {
			t.Fatalf("%s: tampered plugin.wasm: got %v, want %v", id, err, releases.ErrChecksum)
		}
		t.Logf("%s: tampered plugin.wasm refused: %v", id, err)
		if pluginInstalled(t, h, id) {
			t.Fatalf("%s installed after a tampered download", id)
		}
	})

	for _, id := range officialIDs {
		t.Run(id, func(t *testing.T) {
			if tags[id] == "" {
				t.Skipf("no release for %s in %s/%s", id, cfg.owner, cfg.name)
			}
			prev := h.T
			h.T = t
			defer func() { h.T = prev }()
			installFromRelease(t, h, cfg, id, tags[id], release)
		})
	}
}

func installFromRelease(t *testing.T, h *Harness, cfg releaseConfig, id, tag string, release bool) {
	ctx := context.Background()
	src := installer.Source{Repo: cfg.repo(id), Client: cfg.source(cfg.transport), Tag: tag}
	plan, err := h.Engine.Plan(ctx, src, "prod", nil)
	if errors.Is(err, installer.ErrMutable) {
		t.Fatalf("%s %s: %v: turn on immutable releases for %s/%s and publish again", id, tag, err, cfg.owner, cfg.name)
	}
	if err != nil {
		t.Fatalf("plan %s %s: %v", id, tag, err)
	}
	if plan.Developer {
		t.Fatalf("%s: plan is a developer (local folder) install", id)
	}
	if plan.Tag != tag || plan.ID != id {
		t.Fatalf("plan id %s tag %s, want %s %s", plan.ID, plan.Tag, id, tag)
	}
	h.Approve(1)
	if err := h.Engine.Install(ctx, plan, installer.Choices{}, "Add "+id+" to vault prod."); err != nil {
		t.Fatalf("install %s %s: %v", id, tag, err)
	}
	if !pluginInstalled(t, h, id) {
		t.Fatalf("%s is not recorded as installed", id)
	}
	if left := h.Bio.Queued(); left != 0 {
		t.Fatalf("%d scripted Touch ID approvals left over", left)
	}

	// Every daemon the plan lists is running.
	want := map[string]bool{}
	for _, d := range plan.Daemons {
		want[d.Name] = true
	}
	var rows []engine.Process
	waitUntilFor(t, 60*time.Second, func() bool {
		list, err := h.Engine.Processes(ctx, "prod")
		if err != nil {
			return false
		}
		rows = rows[:0]
		running := 0
		for _, p := range list.Processes {
			if p.Plugin != id || p.Kind != engine.KindDaemon {
				continue
			}
			rows = append(rows, p)
			if want[p.Name] && p.State == engine.ProcRunning {
				running++
			}
		}
		return running == len(want)
	}, func() string { return fmt.Sprintf("%s daemons %v not all running: %+v", id, keys(want), rows) })
	t.Logf("%s: daemons running: %v", id, keys(want))

	// Which bytes the engine pushed for each daemon.
	for _, p := range h.DaemonPicks() {
		if p.Plugin != id {
			continue
		}
		if release {
			if p.Pushed != p.Installed {
				t.Fatalf("%s/%s: pushed %s, want the release daemon %s", id, p.Daemon, p.Pushed, p.Installed)
			}
			if err := sumBeside(p.Installed); err != nil {
				t.Fatalf("%s/%s: %v", id, p.Daemon, err)
			}
			t.Logf("%s/%s: release daemon %s", id, p.Daemon, filepath.Base(p.Installed))
		} else {
			t.Logf("%s/%s: host-built daemon substituted for %s", id, p.Daemon, filepath.Base(p.Installed))
		}
	}

	// The tab renders.
	view := h.View("prod", id)
	var doc any
	if err := json.Unmarshal(view, &doc); err != nil || len(bytes.TrimSpace(view)) <= 2 {
		t.Fatalf("%s view is empty or not JSON (%v): %s", id, err, view)
	}
	if s := officialViewText[id]; !strings.Contains(string(view), s) {
		t.Fatalf("%s view lacks %q: %s", id, s, view)
	}
	t.Logf("%s: tab renders (%d bytes)", id, len(view))
}

// releaseDaemonsRunnable reports whether this host can execute the linux
// daemon assets the installer stored for runtime.GOARCH.
func releaseDaemonsRunnable() (bool, string) {
	if runtime.GOOS != "linux" {
		return false, runtime.GOOS + " cannot execute linux daemons"
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return false, "no release daemon for linux/" + runtime.GOARCH
	}
	return true, ""
}

// sumBeside checks path against the SHA256SUMS the installer stored in
// the same folder: the daemon that ran is the published asset.
func sumBeside(path string) error {
	f, err := os.Open(filepath.Join(filepath.Dir(path), releases.SumsName))
	if err != nil {
		return fmt.Errorf("release SHA256SUMS beside %s: %w", path, err)
	}
	defer f.Close()
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	got := hex.EncodeToString(sum[:])
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == filepath.Base(path) {
			if fields[0] != got {
				return fmt.Errorf("%s: sha256 %s, SHA256SUMS says %s", path, got, fields[0])
			}
			return nil
		}
	}
	return fmt.Errorf("%s is not listed in SHA256SUMS", filepath.Base(path))
}

func waitUntilFor(t *testing.T, d time.Duration, fn func() bool, why func() string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !fn() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s: %s", d, why())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// realTransport trusts the public roots. NewHarness points SSL_CERT_FILE
// at its fake CA, which Go's Linux root loader would read, so the roots
// are loaded here from the system bundle explicitly. macOS uses the
// platform verifier, which ignores SSL_CERT_FILE.
func realTransport() (*http.Transport, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if runtime.GOOS == "darwin" {
		return tr, nil
	}
	for _, f := range []string{
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/etc/ssl/ca-bundle.pem",
		"/etc/pki/tls/cacert.pem",
		"/etc/ssl/cert.pem",
	} {
		pem, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			continue
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		return tr, nil
	}
	return nil, errors.New("no system CA bundle found")
}

// apiAuth adds a bearer token to requests for host only. Asset downloads
// redirect to other hosts and never see it.
type apiAuth struct {
	base  http.RoundTripper
	host  string
	token string
}

func (a *apiAuth) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == "https" && strings.EqualFold(req.URL.Host, a.host) {
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	return a.base.RoundTrip(req)
}

func lookupRepoID(rt http.RoundTripper, owner, name string) (int64, error) {
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(name), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := (&http.Client{Transport: rt, Timeout: time.Minute}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("status %d", resp.StatusCode)
	}
	var doc struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return 0, err
	}
	if doc.ID <= 0 {
		return 0, errors.New("no id in response")
	}
	return doc.ID, nil
}

// flipTransport flips one byte of every 200 response for a URL whose path
// ends in suffix, and of every hop that URL redirects to (GitHub sends
// release assets to another host).
type flipTransport struct {
	base   http.RoundTripper
	suffix string

	mu     sync.Mutex
	follow map[string]bool
	count  int
}

func (f *flipTransport) flipped() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.count
}

func (f *flipTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := f.base.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.follow == nil {
		f.follow = map[string]bool{}
	}
	if !strings.HasSuffix(req.URL.Path, f.suffix) && !f.follow[req.URL.String()] {
		return resp, nil
	}
	if loc := resp.Header.Get("Location"); resp.StatusCode >= 300 && resp.StatusCode < 400 && loc != "" {
		if next, err := req.URL.Parse(loc); err == nil {
			f.follow[next.String()] = true
		}
		return resp, nil
	}
	if resp.StatusCode != http.StatusOK {
		return resp, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, releases.MaxAssetBytes+1))
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		body[len(body)/2] ^= 0x01
		f.count++
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}
