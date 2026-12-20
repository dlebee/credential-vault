//go:build live

package resolver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/spec/manifest"
)

func TestLiveOfficialTools(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	root := filepath.Join(filepath.Dir(file), "..", "..")
	cache := filepath.Join(filepath.Dir(file), "livecache")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &cacheTransport{dir: cache, base: http.DefaultTransport}}
	ids := []string{"kubernetes", "azure-cli", "github-cli", "git", "digitalocean", "linode"}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	for _, arch := range []string{"arm64", "amd64"} {
		for _, id := range ids {
			raw, err := os.ReadFile(filepath.Join(root, "plugins", id, "cvplugin.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			m, err := manifest.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			include := map[string]bool{}
			for name, tool := range m.Tools {
				if tool.Optional {
					include[name] = true
				}
			}
			lock, err := Resolve(ctx, m, arch, Options{
				IncludeOptional: include,
				Sources:         &toolsrc.Resolver{Client: client},
			})
			if err != nil {
				t.Fatalf("%s %s: %v", id, arch, err)
			}
			for _, tool := range lock.Tools {
				dst := filepath.Join(t.TempDir(), tool.Name)
				if err := Fetch(ctx, tool, dst); err != nil {
					t.Fatalf("fetch %s %s %s: %v", id, arch, tool.Name, err)
				}
				sum := fileSHA(t, dst)
				if sum != tool.SHA256 {
					t.Fatalf("%s %s hash %s want %s", tool.Name, arch, sum, tool.SHA256)
				}
				t.Logf("%s %s %s %s %s", arch, id, tool.Name, tool.Version, tool.SHA256)
				for _, extra := range tool.Files {
					ed := filepath.Join(t.TempDir(), extra.Name)
					if err := FetchFile(ctx, extra, ed); err != nil {
						t.Fatalf("fetch dep %s: %v", extra.Name, err)
					}
				}
			}
		}
	}
}

type cacheTransport struct {
	dir  string
	base http.RoundTripper
}

func (c *cacheTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet {
		return c.base.RoundTrip(req)
	}
	sum := sha256.Sum256([]byte(req.URL.String()))
	path := filepath.Join(c.dir, hex.EncodeToString(sum[:]))
	if body, err := os.ReadFile(path); err == nil {
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(bytes.NewReader(body)),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	}
	resp, err := c.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return resp, nil
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	_ = os.WriteFile(path, body, 0o600)
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

func fileSHA(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}
