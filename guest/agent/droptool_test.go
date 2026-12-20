package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// drop-tool removes an installed tool and its have marker, so the next
// unlock does not count it as installed; it refuses names that are paths.
func TestDropTool(t *testing.T) {
	dir := t.TempDir()
	_, ln := servePlain(t, dir, 1<<20, &memDisk{})
	body := []byte("k9s bytes")
	h := sha256.Sum256(body)
	sum := hex.EncodeToString(h[:])
	ask := func(fields map[string]any) string {
		hdr, _ := json.Marshal(fields)
		return exchange(t, dial(t, ln), string(hdr)+"\n", nil, false)
	}
	hdr, _ := json.Marshal(map[string]any{"op": "tool", "name": "k9s", "sha256": sum, "size": len(body)})
	if got := exchange(t, dial(t, ln), string(hdr)+"\n", body, false); got != "ok\n" {
		t.Fatalf("push %q", got)
	}
	tool := filepath.Join(dir, "tools", "k9s")
	if _, err := os.Stat(tool); err != nil {
		t.Fatal(err)
	}
	if got := ask(map[string]any{"op": "drop-tool", "name": "k9s"}); got != "ok\n" {
		t.Fatalf("drop %q", got)
	}
	if _, err := os.Stat(tool); !os.IsNotExist(err) {
		t.Fatalf("tool still there: %v", err)
	}
	if got := ask(map[string]any{"op": "have", "kind": "tool", "name": "k9s", "sha256": sum}); got == "ok\n" {
		t.Fatal("have after drop")
	}
	if got := ask(map[string]any{"op": "drop-tool", "name": "k9s"}); got != "ok\n" {
		t.Fatalf("dropping a missing tool %q", got)
	}
	for _, bad := range []map[string]any{
		{"op": "drop-tool", "name": "../tools"},
		{"op": "drop-tool", "name": "k9s", "path": "/"},
	} {
		if got := ask(bad); !strings.HasPrefix(got, "error ") {
			t.Fatalf("%v: %q", bad, got)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "tools")); err != nil {
		t.Fatal("the tools folder itself was removed")
	}
}
