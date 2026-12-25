package resolver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/toolsrc"
)

func TestFetchWritesCheckedFile(t *testing.T) {
	t.Parallel()
	body := []byte("kubectl-bytes")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "credential-vault" {
			t.Errorf("user agent %q", r.Header.Get("User-Agent"))
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)

	locked := Locked{
		Name: "kubectl", Version: "1.39.8", URL: srv.URL + "/kubectl",
		SHA256: digest(body), Size: int64(len(body)), VerifiedBy: "dl.k8s.io", Range: "1.39.8",
	}
	dir := t.TempDir()
	dst := filepath.Join(dir, "kubectl")
	if err := os.WriteFile(dst, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Fetch(context.Background(), locked, dst); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(body) {
		t.Fatalf("body %q", got)
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	if leftovers(t, dir) {
		t.Fatal("temp file left behind")
	}

	bad := locked
	bad.SHA256 = flip(bad.SHA256)
	if err := os.WriteFile(dst, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = Fetch(context.Background(), bad, dst)
	if !errors.Is(err, toolsrc.ErrChecksumMismatch) {
		t.Fatalf("checksum: %v", err)
	}
	got, err = os.ReadFile(dst)
	if err != nil || string(got) != "keep" {
		t.Fatalf("dst after bad checksum %q %v", got, err)
	}

	short := locked
	short.Size = int64(len(body) - 1)
	err = Fetch(context.Background(), short, dst)
	if !errors.Is(err, ErrSize) {
		t.Fatalf("size: %v", err)
	}
	got, err = os.ReadFile(dst)
	if err != nil || string(got) != "keep" {
		t.Fatalf("dst after bad size %q %v", got, err)
	}
	if leftovers(t, dir) {
		t.Fatal("temp file left after failure")
	}
}

func TestFetchEdges(t *testing.T) {
	t.Parallel()
	body := []byte("file")
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/file", http.StatusFound)
	})
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	})
	mux.HandleFunc("/missing", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	mux.HandleFunc("/short", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hi"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	dst := filepath.Join(t.TempDir(), "out")
	base := Locked{Name: "tool", Version: "1.0.0", SHA256: digest(body), Size: int64(len(body)), VerifiedBy: "pin"}

	t.Run("redirect", func(t *testing.T) {
		locked := base
		locked.URL = srv.URL + "/start"
		if err := Fetch(context.Background(), locked, dst); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(dst)
		if err != nil || string(got) != string(body) {
			t.Fatalf("%q %v", got, err)
		}
	})

	cases := []struct {
		name string
		lock Locked
		ctx  context.Context
		dst  string
		is   error
		text string
	}{
		{name: "nil context", lock: base, text: "nil context"},
		{
			name: "cancelled",
			lock: Locked{Name: "tool", Version: "1.0.0", URL: srv.URL + "/file", SHA256: digest(body), VerifiedBy: "pin"},
			ctx:  canceled(),
			dst:  dst,
			is:   context.Canceled,
		},
		{name: "no checksum", lock: Locked{Name: "tool", Version: "1.0.0", URL: srv.URL + "/file"}, dst: dst, is: toolsrc.ErrChecksumMissing},
		{name: "file url", lock: Locked{Name: "tool", Version: "1.0.0", URL: "file:///does-not-exist", SHA256: digest(body), VerifiedBy: "pin"}, dst: dst, text: "url"},
		{name: "status", lock: lockedAt(base, srv.URL+"/missing"), dst: dst, text: "status 404"},
		{name: "redirect loop", lock: lockedAt(base, srv.URL+"/loop"), dst: dst, text: "redirect"},
		{name: "short body", lock: lockedAt(base, srv.URL+"/short"), dst: dst, is: ErrSize},
	}
	before := hits.Load()
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			ctx := tt.ctx
			if ctx == nil && tt.name != "nil context" {
				ctx = context.Background()
			}
			err := Fetch(ctx, tt.lock, tt.dst)
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Fatalf("got %v", err)
			}
			if tt.text != "" && (err == nil || !strings.Contains(err.Error(), tt.text)) {
				t.Fatalf("got %v", err)
			}
			if err == nil {
				t.Fatal("expected an error")
			}
		})
	}
	if hits.Load() != before {
		t.Fatalf("refused fetches still hit the file handler: %d", hits.Load()-before)
	}
}

func lockedAt(base Locked, rawURL string) Locked {
	base.URL = rawURL
	return base
}

func canceled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func flip(sum string) string {
	last := sum[len(sum)-1]
	if last == 'a' {
		return sum[:len(sum)-1] + "b"
	}
	return sum[:len(sum)-1] + "a"
}

func leftovers(t *testing.T, dir string) bool {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range ents {
		if strings.HasPrefix(ent.Name(), ".fetch-") {
			return true
		}
	}
	return false
}
