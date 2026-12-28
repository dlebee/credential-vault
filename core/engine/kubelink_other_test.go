//go:build !windows

package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Two copies of the app, each with its own data folder, share the person's
// one ~/.kube/config. The second says who has it, and leaves it alone.
func TestKubeHookupSeesAnotherCopyOfTheApp(t *testing.T) {
	home := t.TempDir()
	hookup := func(root string) kubeHookup {
		return kubeHookup{
			path:   filepath.Join(home, ".kube", "config"),
			target: filepath.Join(root, "exports", "kubernetes", "kube", "config"),
			backup: filepath.Join(root, "kube-hookup", "backup"),
		}
	}
	first, second := hookup(filepath.Join(home, ".cv")), hookup(filepath.Join(home, ".cv-test"))
	if err := os.MkdirAll(filepath.Dir(first.path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(first.path, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := first.on(); err != nil {
		t.Fatal(err)
	}
	if got := second.state(); got != "other" {
		t.Fatalf("state %q, want other", got)
	}
	if got := second.otherOwner(); got != filepath.Join(home, ".cv") {
		t.Fatalf("owner %q", got)
	}
	if err := second.on(); err == nil || !strings.Contains(err.Error(), filepath.Join(home, ".cv")) {
		t.Fatalf("on while another copy has it: %v", err)
	}
	if err := second.off(); err != nil {
		t.Fatal(err)
	}
	if first.state() != "on" {
		t.Fatal("the second copy took the first one's link away")
	}
	// A link of the person's own is not another copy of the app.
	if err := first.off(); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(home, "kube.yaml")
	_ = os.WriteFile(mine, []byte("mine"), 0o600)
	_ = os.Remove(first.path)
	if err := os.Symlink(mine, first.path); err != nil {
		t.Fatal(err)
	}
	if got := second.state(); got != "off" {
		t.Fatalf("state with the person's own link: %q", got)
	}
}
