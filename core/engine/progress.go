package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/spec/manifest"
)

// EventInstall reports install progress. Phase is one of:
//
//	"download"  a file is coming down to this Mac (Item, Done, Total bytes)
//	"approve"   every download is done and checked; Touch ID is next
//	"transfer"  files are going into the vault (Item, Done and Total count items)
//	"removing"  removal was approved; the plugin is being stopped and deleted
//	"done"      the install or removal ended (also sent after a failure)
const EventInstall EventKind = "install.progress"

// progressMinBytes is the smallest response worth a progress line or a
// cache entry: API pages and checksum files are below it.
const progressMinBytes = 256 << 10

// trackTransport reports large downloads as install progress and keeps
// each one in the download cache under its sha256, so a file fetched while
// a plan is read is not downloaded again at install or at unlock.
type trackTransport struct {
	e    *Engine
	base http.RoundTripper
}

// urlFresh is how long a URL is answered from the cache without asking the
// site again. Reading a plan, reading it again at Add, and the install all
// fetch the same files within minutes; an hour covers that, and a package
// index is never older than that.
const urlFresh = time.Hour

func (e *Engine) urlNote(rawURL string) string {
	dir := e.cacheDir()
	if dir == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(rawURL))
	return filepath.Join(dir, "url-"+hex.EncodeToString(sum[:]))
}

// recent returns the cached body a URL gave within urlFresh, or nil.
func (e *Engine) recent(rawURL string) []byte {
	note := e.urlNote(rawURL)
	if note == "" {
		return nil
	}
	st, err := os.Stat(note)
	if err != nil || time.Since(st.ModTime()) > urlFresh {
		return nil
	}
	sum, err := os.ReadFile(note)
	if err != nil {
		return nil
	}
	return e.cached(string(sum))
}

func (t *trackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodGet {
		if body := t.e.recent(req.URL.String()); body != nil {
			return &http.Response{
				Status:        "200 OK",
				StatusCode:    http.StatusOK,
				Proto:         "HTTP/1.1",
				ProtoMajor:    1,
				ProtoMinor:    1,
				Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
				Body:          io.NopCloser(bytes.NewReader(body)),
				ContentLength: int64(len(body)),
				Request:       req,
			}, nil
		}
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil || req.Method != http.MethodGet || resp.StatusCode != http.StatusOK ||
		resp.ContentLength < progressMinBytes || resp.Uncompressed {
		return resp, err
	}
	b := &trackBody{
		rc:    resp.Body,
		e:     t.e,
		item:  fileName(resp, req),
		url:   req.URL.String(),
		total: resp.ContentLength,
		sum:   sha256.New(),
	}
	if dir := t.e.cacheDir(); dir != "" && os.MkdirAll(dir, 0o700) == nil {
		if f, err := os.CreateTemp(dir, "dl.part-*"); err == nil {
			b.file = f
		}
	}
	resp.Body = b
	return resp, nil
}

// fileName is what a download is called: the name the server gives it (GitHub
// sends files from addresses that end in a number or an id), or the end of
// its address. A name that says nothing is left out.
func fileName(resp *http.Response, req *http.Request) string {
	name := path.Base(req.URL.Path)
	if _, p, err := mime.ParseMediaType(resp.Header.Get("Content-Disposition")); err == nil && p["filename"] != "" {
		name = path.Base(strings.ReplaceAll(p["filename"], `\`, "/"))
	}
	if !strings.Contains(name, ".") || len(name) > 80 {
		return ""
	}
	return name
}

type trackBody struct {
	rc    io.ReadCloser
	e     *Engine
	item  string
	url   string
	total int64
	done  int64
	last  time.Time
	sum   hash.Hash
	file  *os.File
	once  sync.Once
}

func (b *trackBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 {
		b.done += int64(n)
		b.sum.Write(p[:n])
		if b.file != nil {
			if _, werr := b.file.Write(p[:n]); werr != nil {
				b.dropFile()
			}
		}
		if now := time.Now(); now.Sub(b.last) > 200*time.Millisecond || b.done == b.total {
			b.last = now
			b.e.emit(Event{Kind: EventInstall, State: "download", Reason: b.item, Done: b.done, Total: b.total})
		}
	}
	if err == io.EOF {
		b.finish()
	}
	return n, err
}

func (b *trackBody) Close() error {
	b.finish()
	return b.rc.Close()
}

func (b *trackBody) dropFile() {
	if b.file != nil {
		name := b.file.Name()
		b.file.Close()
		os.Remove(name)
		b.file = nil
	}
}

// finish keeps a complete body under its digest and drops a partial one.
func (b *trackBody) finish() {
	b.once.Do(func() {
		if b.file == nil {
			return
		}
		name := b.file.Name()
		err := b.file.Close()
		b.file = nil
		if err != nil || b.done != b.total {
			os.Remove(name)
			return
		}
		sum := hex.EncodeToString(b.sum.Sum(nil))
		dst := filepath.Join(filepath.Dir(name), sum)
		if os.Rename(name, dst) != nil {
			os.Remove(name)
			return
		}
		if note := b.e.urlNote(b.url); note != "" {
			_ = os.WriteFile(note, []byte(sum), 0o600)
		}
	})
}

// httpClient is the engine's download client: redirects as usual, with
// progress and the download cache.
func (e *Engine) httpClient() *http.Client {
	return &http.Client{Transport: &trackTransport{e: e, base: http.DefaultTransport}}
}

// prefetch brings every file an install needs onto this Mac before Touch
// ID is asked: runtime packages, tools and their extra files. Each is
// checked against its pinned digest. Files already in the cache cost
// nothing.
func (e *Engine) prefetch(ctx context.Context, m *manifest.Manifest, lock resolver.Lock) error {
	if !e.liveInstall() || m == nil {
		return nil
	}
	layers, err := e.neededLayers(m)
	if err != nil {
		return err
	}
	for _, layer := range layers {
		for _, pkg := range layer.Packages[e.arch] {
			if _, err := e.download(ctx, pkg.URL, pkg.SHA256, pkg.Size); err != nil {
				return err
			}
		}
	}
	dir, err := os.MkdirTemp("", "cv-prefetch-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for _, tool := range lock.Tools {
		for _, extra := range tool.Files {
			if _, err := e.fetchExtra(ctx, extra, dir, extra.Name); err != nil {
				return err
			}
		}
		if _, err := e.fetchLocked(ctx, tool, dir); err != nil {
			return err
		}
	}
	return nil
}

// installProgress sends one install progress event for a vault's plugin.
func (e *Engine) installProgress(plan installer.InstallPlan, phase, item string, done, total int64) {
	e.emit(Event{Kind: EventInstall, Vault: plan.Vault, Plugin: plan.ID, State: phase, Reason: item, Done: done, Total: total})
}
