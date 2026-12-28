//go:build !windows

package engine

import (
	"os"
	"path/filepath"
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
	// Off in the copy that does not have it changes nothing.
	if err := second.off(); err != nil {
		t.Fatal(err)
	}
	if first.state() != "on" {
		t.Fatal("off in the second copy took the first one's link away")
	}
	// On takes it over. The person's file stays set aside, once.
	if err := second.on(); err != nil {
		t.Fatal(err)
	}
	if second.state() != "on" || first.state() != "other" {
		t.Fatalf("after taking over: second %s, first %s", second.state(), first.state())
	}
	if raw, _ := os.ReadFile(first.aside()); string(raw) != "mine" {
		t.Fatalf("the person's file after taking over: %q", raw)
	}
	// And back, then off: the person's own file returns, and nobody has it.
	if err := first.on(); err != nil {
		t.Fatal(err)
	}
	if err := first.off(); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(first.path); string(raw) != "mine" {
		t.Fatalf("after off: %q", raw)
	}
	if fi, err := os.Lstat(first.path); err != nil || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("after off the file is still a link: %v", err)
	}
	if first.state() != "off" || second.state() != "off" {
		t.Fatalf("after off: first %s, second %s", first.state(), second.state())
	}
	// A link of the person's own is not another copy of the app.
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
