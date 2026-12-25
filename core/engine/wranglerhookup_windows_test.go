//go:build windows

package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestWranglerHookupOnWindows(t *testing.T) {
	root := t.TempDir()
	var base, token string
	refuse := errors.New("one of your own")
	e := &Engine{root: root, approver: &stubApprover{result: biometric.Approved},
		home:        func() (string, error) { return t.TempDir(), nil },
		wranglerEnv: func(_ context.Context, b, tok string) error { base, token = b, tok; return refuse }}
	dir := filepath.Join(root, "channels", "dev", "cloudflare", "api")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "port"), []byte("4101\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hold := "cv-vault-" + strings.Repeat("a", 64)
	call := func(op string) string {
		t.Helper()
		r, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]string{"op": op, "token": hold})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := e.hostMacHookup(context.Background(), "dev", "cloudflare", &manifest.Manifest{ID: "cloudflare", Repository: manifest.OfficialRepository}, r)
		return string(raw)
	}
	if got := call("on"); !strings.Contains(got, "one of your own") || !strings.Contains(call("get"), `"state":"off"`) {
		t.Fatalf("refused: %s", got)
	}
	refuse = nil
	if got := call("on"); !strings.Contains(got, `"state":"on"`) || base != "http://127.0.0.1:4101/client/v4" || token != hold {
		t.Fatalf("on: %s, %q %q", got, base, token)
	}
	if got := call("off"); !strings.Contains(got, `"state":"off"`) || token != "" {
		t.Fatalf("off: %s, %q", got, token)
	}
}
