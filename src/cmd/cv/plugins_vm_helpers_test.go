//go:build darwin && integration

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pinCache keeps the real pinned plugin files for the VM tests, under
// build/downloads/plugins/<sha256>. A missing file is fetched once from its
// real URL by the engine's own downloader (TLS verified, size and SHA-256
// checked), so every pin in the manifest is proven downloadable and correct.
func pinCache(t *testing.T, ids ...string) string {
	t.Helper()
	dir, _ := filepath.Abs("../../../build/downloads/plugins")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		p, ok := manifest[id]
		if !ok {
			t.Fatalf("no pin for %s", id)
		}
		for _, a := range p.Artifacts {
			dst := filepath.Join(dir, a.SHA256)
			if st, err := os.Stat(dst); err == nil && st.Size() == a.Size {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			f, err := download(ctx, a, dir)
			cancel()
			if err != nil {
				t.Fatalf("real pin %s: %v", a.URL, err)
			}
			if err := os.Rename(f, dst); err != nil {
				t.Fatal(err)
			}
			t.Logf("cached real pin %s (%d bytes, SHA-256 checked)", a.fileName(), a.Size)
		}
	}
	return dir
}

// rpmCache keeps the real pinned runtime RPMs, under build/downloads/rpm/<sha256>
// (the same cache `cv-runtimes fetch` fills). A missing one is fetched once
// from packages.microsoft.com by the engine's own downloader.
func rpmCache(t *testing.T) string {
	t.Helper()
	dir, _ := filepath.Abs("../../../build/downloads/rpm")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, r := range runtimePins {
		for _, a := range r.artifacts() {
			dst := filepath.Join(dir, a.SHA256)
			if st, err := os.Stat(dst); err == nil && st.Size() == a.Size {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			f, err := download(ctx, a, dir)
			cancel()
			if err != nil {
				t.Fatalf("real runtime pin %s: %v", a.URL, err)
			}
			if err := os.Rename(f, dst); err != nil {
				t.Fatal(err)
			}
			t.Logf("cached real runtime pin %s", a.fileName())
		}
	}
	return dir
}

// servePins serves the cached real pins (the plugins' files and every
// runtime's RPMs) from a local HTTPS server and points the manifests at it,
// so installs in VM tests don't use the network. File names are kept (the
// vault sees the same names as from the real URLs).
func servePins(t *testing.T, ids ...string) {
	t.Helper()
	dir := pinCache(t, ids...)
	rpms := rpmCache(t)
	byName := map[string]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sha, ok := byName[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/rpm/") {
			http.ServeFile(w, r, filepath.Join(rpms, sha))
			return
		}
		http.ServeFile(w, r, filepath.Join(dir, sha))
	}))
	t.Cleanup(srv.Close)
	m := map[string]pluginPin{}
	for id, p := range manifest {
		q := p
		q.Artifacts = nil
		for _, a := range p.Artifacts {
			b := a
			path := "/" + id + "/" + a.SHA256[:8] + "/" + a.fileName()
			byName[path] = a.SHA256
			b.URL = srv.URL + path
			q.Artifacts = append(q.Artifacts, b)
		}
		m[id] = q
	}
	rm := map[string]runtimePin{}
	for n, r := range runtimePins {
		q := r
		q.Packages = nil
		for _, p := range r.Packages {
			b := p
			path := "/rpm/" + p.SHA256[:8] + "/" + filepath.Base(p.URL)
			byName[path] = p.SHA256
			b.URL = srv.URL + path
			q.Packages = append(q.Packages, b)
		}
		rm[n] = q
	}
	old, oldRT, oldClient := manifest, runtimePins, downloadClient
	manifest, runtimePins = m, rm
	c := srv.Client()
	c.CheckRedirect = oldClient.CheckRedirect
	downloadClient = c
	t.Cleanup(func() { manifest, runtimePins, downloadClient = old, oldRT, oldClient })
}

// vaultImages points the engine at build/images, or skips the test.
func vaultImages(t *testing.T) {
	t.Helper()
	imgs, _ := filepath.Abs("../../../build/images")
	if _, err := os.Stat(imgs + "/initramfs.gz"); err != nil {
		t.Skip("no vault images (make images)")
	}
	t.Setenv("CV_IMAGES", imgs)
}

// sh runs a bash script in the vault (needs the Shell plugin).
func sh(s *session, vaultName, script string, args ...string) (bool, string) {
	s.t.Helper()
	r := s.do(request{Op: "run", Vault: vaultName, Argv: append([]string{"bash", "-c", script, "x"}, args...)})
	return r.OK, strings.Join(s.lines, "\n")
}

// connectStatus asks the vault's egress proxy for a tunnel to target, the
// way every tool in the vault does (bash's /dev/tcp: there is no curl), and
// returns the proxy's status line.
func connectStatus(s *session, vaultName, target string) string {
	s.t.Helper()
	_, out := sh(s, vaultName, `exec 3<>/dev/tcp/127.0.0.1/3128 && printf 'CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' "$1" "$1" >&3 && timeout 15 head -1 <&3 | tr -d '\r'`, target)
	return strings.TrimSpace(out)
}

// addPlugins adds plugins the way the app's catalog does (install, then rules).
func addPlugins(t *testing.T, s *session, vaultName string, ids ...string) {
	t.Helper()
	for _, id := range ids {
		t0 := time.Now()
		r := s.do(request{Op: "plugin-add", Vault: vaultName, Provider: id})
		if !r.OK {
			t.Fatalf("plugin-add %s: %+v", id, r)
		}
		t.Logf("added %s in %v: %s", id, time.Since(t0).Round(time.Millisecond), strings.Join(r.Output, " "))
	}
}

func runtimeNames(rs []runtimeState) string {
	var n []string
	for _, r := range rs {
		n = append(n, r.Name)
	}
	return strings.Join(n, ",")
}

// withPin replaces one plugin's pin for the test, keeping the others.
func withPin(t *testing.T, id string, p pluginPin) {
	m := map[string]pluginPin{}
	for k, v := range manifest {
		m[k] = v
	}
	m[id] = p
	old := manifest
	manifest = m
	t.Cleanup(func() { manifest = old })
}
