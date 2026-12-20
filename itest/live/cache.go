//go:build live

package live

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

const maxCacheBody = 128 << 20

// cacheDir is the gitignored folder under this package. Never the home directory.
func cacheDir() string {
	return filepath.Join(packageDir(), "cache")
}

func packageDir() string {
	wd, err := os.Getwd()
	if err != nil {
		return "cache"
	}
	return wd
}

type cachedResp struct {
	Status int         `json:"status"`
	Header http.Header `json:"header"`
}

// cacheTransport stores successful GET responses under cache/http, keyed by URL.
// GitHub API pages, PyPI JSON, kubectl version files, and tool bodies all go here
// so a rerun does not spend the unauthenticated GitHub rate limit.
type cacheTransport struct {
	dir  string
	base http.RoundTripper
	mu   sync.Mutex
}

func newCacheClient() *http.Client {
	dir := filepath.Join(cacheDir(), "http")
	_ = os.MkdirAll(dir, 0o700)
	return &http.Client{Transport: &cacheTransport{dir: dir, base: http.DefaultTransport}}
}

func (c *cacheTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || req.URL == nil {
		return c.base.RoundTrip(req)
	}
	key := cacheKey(req.URL.String())
	if resp, ok := c.load(req, key); ok {
		return resp, nil
	}
	resp, err := c.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusForbidden && req.URL.Host == "api.github.com" {
		if wait := rateLimitWait(resp); wait > 0 && wait <= 15*time.Minute {
			_ = resp.Body.Close()
			timer := time.NewTimer(wait)
			select {
			case <-req.Context().Done():
				timer.Stop()
				return nil, req.Context().Err()
			case <-timer.C:
			}
			resp, err = c.base.RoundTrip(req)
			if err != nil {
				return nil, err
			}
		}
	}
	if resp.StatusCode != http.StatusOK {
		return resp, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCacheBody+1))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if len(body) > maxCacheBody {
		return nil, fmt.Errorf("live cache: body exceeds %d bytes", maxCacheBody)
	}
	c.store(key, resp.StatusCode, resp.Header, body)
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	return resp, nil
}

func rateLimitWait(resp *http.Response) time.Duration {
	if resp == nil {
		return 0
	}
	if resp.Header.Get("X-RateLimit-Remaining") != "0" && resp.Header.Get("X-Ratelimit-Remaining") != "0" {
		return 0
	}
	raw := resp.Header.Get("X-RateLimit-Reset")
	if raw == "" {
		raw = resp.Header.Get("X-Ratelimit-Reset")
	}
	sec, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || sec <= 0 {
		return 0
	}
	wait := time.Until(time.Unix(sec, 0)) + 2*time.Second
	if wait < 0 {
		return 0
	}
	return wait
}

func cacheKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (c *cacheTransport) load(req *http.Request, key string) (*http.Response, bool) {
	metaPath := filepath.Join(c.dir, key+".json")
	bodyPath := filepath.Join(c.dir, key+".body")
	meta, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, false
	}
	body, err := os.ReadFile(bodyPath)
	if err != nil {
		return nil, false
	}
	var rec cachedResp
	if err := json.Unmarshal(meta, &rec); err != nil || rec.Status != http.StatusOK {
		return nil, false
	}
	h := rec.Header
	if h == nil {
		h = make(http.Header)
	}
	return &http.Response{
		Status:        "200 OK",
		StatusCode:    rec.Status,
		Header:        h.Clone(),
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
	}, true
}

func (c *cacheTransport) store(key string, status int, header http.Header, body []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = os.MkdirAll(c.dir, 0o700)
	meta, err := json.Marshal(cachedResp{Status: status, Header: header.Clone()})
	if err != nil {
		return
	}
	tmpMeta := filepath.Join(c.dir, key+".json.part")
	tmpBody := filepath.Join(c.dir, key+".body.part")
	if err := os.WriteFile(tmpBody, body, 0o600); err != nil {
		return
	}
	if err := os.WriteFile(tmpMeta, meta, 0o600); err != nil {
		_ = os.Remove(tmpBody)
		return
	}
	_ = os.Rename(tmpBody, filepath.Join(c.dir, key+".body"))
	_ = os.Rename(tmpMeta, filepath.Join(c.dir, key+".json"))
}

func blobPath(sum string) string {
	return filepath.Join(cacheDir(), "sha256", sum)
}

func storeBlob(sum string, body []byte) error {
	dir := filepath.Join(cacheDir(), "sha256")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	dst := blobPath(sum)
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	tmp := dst + ".part"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func loadBlob(sum string) ([]byte, error) {
	return os.ReadFile(blobPath(sum))
}
