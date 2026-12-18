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

// servePins serves the cached real pins from a local HTTPS server and
// points the manifest at it, so installs in VM tests don't use the network.
// File names are kept (the vault sees the same names as from the real URLs).
func servePins(t *testing.T, ids ...string) {
	t.Helper()
	dir := pinCache(t, ids...)
	byName := map[string]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sha, ok := byName[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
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
	old, oldClient := manifest, downloadClient
	manifest = m
	c := srv.Client()
	c.CheckRedirect = oldClient.CheckRedirect
	downloadClient = c
	t.Cleanup(func() { manifest, downloadClient = old, oldClient })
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
