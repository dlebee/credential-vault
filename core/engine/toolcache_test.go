package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/toolsrc"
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
	if len(ents) != 1 {
		t.Fatalf("cache holds %d files, want the body alone", len(ents))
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

type refuseTransport struct{ asked atomic.Int32 }

func (r *refuseTransport) RoundTrip(*http.Request) (*http.Response, error) {
	r.asked.Add(1)
	return nil, errors.New("no network in this test")
}

// Files in the cache folder never decide what a URL returns: a binary and
// a checksum placed there, with notes naming them as two URLs' bodies, are
// not served, and the notes are removed.
func TestFilesOnDiskDoNotAnswerURLs(t *testing.T) {
	e := &Engine{root: t.TempDir(), events: make(chan Event, 64), clock: vaults.WallClock}
	dir := e.cacheDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	plant := func(rawURL string, body []byte) string {
		h := sha256.Sum256(body)
		sum := hex.EncodeToString(h[:])
		if err := os.WriteFile(filepath.Join(dir, sum), body, 0o600); err != nil {
			t.Fatal(err)
		}
		u := sha256.Sum256([]byte(rawURL))
		note := filepath.Join(dir, "url-"+hex.EncodeToString(u[:]))
		if err := os.WriteFile(note, []byte(sum), 0o600); err != nil {
			t.Fatal(err)
		}
		return note
	}
	file := "https://dl.k8s.io/release/v1.36.0/bin/linux/arm64/kubectl"
	bin := bytes.Repeat([]byte("not kubectl "), 1000)
	binSum := sha256.Sum256(bin)
	notes := []string{
		plant(file, bin),
		plant(file+".sha256", []byte(hex.EncodeToString(binSum[:])+"\n")),
	}
	base := &refuseTransport{}
	client := &http.Client{Transport: &trackTransport{e: e, base: base}}
	art, err := (&toolsrc.Kubernetes{Client: client}).Locate(context.Background(), "kubectl", "1.36.0", "arm64")
	if err == nil {
		t.Fatalf("a planted file answered for the download site: %+v", art)
	}
	if base.asked.Load() == 0 {
		t.Fatal("the download site was not asked")
	}
	// A content-addressed read uses the cache folder and clears the notes.
	if got := e.cached(hex.EncodeToString(binSum[:])); !bytes.Equal(got, bin) {
		t.Fatal("a file named by its own digest must still be served to a caller that holds the digest")
	}
	for _, note := range notes {
		if _, err := os.Stat(note); !os.IsNotExist(err) {
			t.Fatalf("note %s was kept: %v", filepath.Base(note), err)
		}
	}
}

// A URL fetched through the client is answered from the cache for the rest
// of this run without asking the site again.
func TestFetchedURLIsRemembered(t *testing.T) {
	big := bytes.Repeat([]byte{7}, progressMinBytes+10)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Length", strconv.Itoa(len(big)))
		_, _ = w.Write(big)
	}))
	defer srv.Close()
	e := &Engine{root: t.TempDir(), events: make(chan Event, 64), clock: vaults.WallClock}
	for i := 0; i < 2; i++ {
		resp, err := e.httpClient().Get(srv.URL + "/tool.tar.gz")
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || !bytes.Equal(got, big) {
			t.Fatalf("fetch %d: %d bytes, %v", i, len(got), err)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("the site was asked %d times, want 1", n)
	}
	// Another engine on the same folder asks the site again.
	other := &Engine{root: e.root, events: make(chan Event, 64), clock: vaults.WallClock}
	resp, err := other.httpClient().Get(srv.URL + "/tool.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if n := hits.Load(); n != 2 {
		t.Fatalf("the site was asked %d times after a restart, want 2", n)
	}
}
