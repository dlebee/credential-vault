package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	l := Log{Path: p}
	for _, ev := range []string{"vault.create", "vault.unlock", "vault.lock"} {
		if _, err := l.Append(Entry{Actor: "you", Event: ev, Vault: "prod", Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := l.Verify(); err != nil || n != 3 {
		t.Fatalf("verify: %d %v", n, err)
	}

	raw, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")

	// Edit an entry.
	edited := strings.Replace(raw2(lines), `"vault.unlock"`, `"vault.lock"`, 1)
	os.WriteFile(p, []byte(edited), 0o600)
	if _, err := l.Verify(); err == nil || !strings.Contains(err.Error(), "entry 2") {
		t.Fatalf("edit not caught: %v", err)
	}

	// Remove an entry.
	os.WriteFile(p, []byte(lines[0]+"\n"+lines[2]+"\n"), 0o600)
	if _, err := l.Verify(); err == nil {
		t.Fatal("removal not caught")
	}
}

func raw2(lines []string) string { return strings.Join(lines, "\n") + "\n" }
