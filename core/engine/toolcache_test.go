package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/dlebee/credential-vault/core/vaults"
)

// A runtime package is downloaded once and then served from the cache; a
// damaged cache entry is thrown away and downloaded again.
func TestDownloadCache(t *testing.T) {
	body := []byte("runtime package bytes")
	h := sha256.Sum256(body)
	sum := hex.EncodeToString(h[:])
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	e := &Engine{root: t.TempDir()}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		got, err := e.download(ctx, srv.URL+"/pkg.rpm", sum, int64(len(body)))
		if err != nil || string(got) != string(body) {
			t.Fatalf("download %d: %q %v", i, got, err)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("downloads %d, want 1", n)
	}
	if err := os.WriteFile(filepath.Join(e.cacheDir(), sum), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := e.download(ctx, srv.URL+"/pkg.rpm", sum, int64(len(body))); err != nil || string(got) != string(body) {
		t.Fatalf("after damage: %q %v", got, err)
	}
	if n := hits.Load(); n != 2 {
		t.Fatalf("downloads %d after a damaged entry, want 2", n)
	}
	if e.cached("not-a-digest") != nil || (&Engine{}).cached(sum) != nil {
		t.Fatal("bad digest or no root must not hit the cache")
	}
}

// A large download through the engine's client reports byte progress and
// lands in the cache under its digest; a small one does neither.
func TestTrackedDownload(t *testing.T) {
	big := make([]byte, progressMinBytes+1234)
	for i := range big {
		big[i] = byte(i)
	}
	h := sha256.Sum256(big)
	sum := hex.EncodeToString(h[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/small.json" {
			_, _ = w.Write([]byte("{}"))
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(big)))
		_, _ = w.Write(big)
	}))
	e := &Engine{root: t.TempDir(), events: make(chan Event, 64), clock: vaults.WallClock}
	for _, p := range []string{"/small.json", "/tool.tar.gz"} {
		resp, err := e.httpClient().Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if e.cached(sum) == nil {
		t.Fatal("download was not kept in the cache")
	}
	var last Event
	n := 0
	for len(e.events) > 0 {
		last = <-e.events
		n++
		if last.Kind != EventInstall || last.State != "download" || last.Reason != "tool.tar.gz" {
			t.Fatalf("event %+v", last)
		}
	}
	if n == 0 || last.Done != int64(len(big)) || last.Total != int64(len(big)) {
		t.Fatalf("%d events, last %+v", n, last)
	}
	ents, _ := os.ReadDir(e.cacheDir())
	if len(ents) != 2 {
		t.Fatalf("cache holds %d files, want the body and its URL note", len(ents))
	}
	// The same URL again within the hour is answered from the cache: the
	// plan read twice must not download twice.
	srv.Close()
	resp, err := e.httpClient().Get(srv.URL + "/tool.tar.gz")
	if err != nil {
		t.Fatalf("second fetch went to the network: %v", err)
	}
	again, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Equal(again, big) {
		t.Fatal("cached body differs")
	}
}
