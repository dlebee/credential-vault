//go:build windows

package winsec

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestPrivateDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "b")
	if err := MakePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivate(f); err != nil {
		t.Fatalf("a file inside must inherit: %v", err)
	}
	if out, err := exec.Command("icacls", dir, "/grant", "*S-1-5-32-545:(R)").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
	if err := CheckPrivate(dir); err == nil {
		t.Fatal("a folder Users can read passed")
	}
}

func TestProcessUser(t *testing.T) {
	me, err := CurrentUser()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ProcessUser(uint32(os.Getpid()))
	if err != nil || !got.Equals(me) {
		t.Fatalf("got %v, %v", got, err)
	}
}
