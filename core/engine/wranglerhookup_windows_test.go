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
	t.Cleanup(e.wranglerClose)
	dir := filepath.Join(root, "channels", "dev", "wrangler", "api")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "port"), []byte("4101\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	call := func(op string) string {
		t.Helper()
		r, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]any{"op": op, "follow": true})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := e.hostMacHookup(context.Background(), "dev", "wrangler", &manifest.Manifest{ID: "wrangler", Repository: manifest.OfficialRepository}, r)
		return string(raw)
	}
	if got := call("on"); !strings.Contains(got, "one of your own") || !strings.Contains(call("get"), `"state":"off"`) {
		t.Fatalf("refused: %s", got)
	}
	refuse = nil
	if got := call("on"); !strings.Contains(got, `"state":"on"`) || !strings.HasPrefix(base, "http://127.0.0.1:") || !wranglerPlaceholder.MatchString(token) {
		t.Fatalf("on: %s, %q %q", got, base, token)
	}
	if got := call("off"); !strings.Contains(got, `"state":"off"`) || token != "" {
		t.Fatalf("off: %s, %q", got, token)
	}
}
