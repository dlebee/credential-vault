package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAcquireLockExclusive(t *testing.T) {
	root := t.TempDir()
	a, err := AcquireLock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	if _, err := AcquireLock(root); err != ErrAlreadyRunning {
		t.Fatalf("second lock: %v", err)
	}
	info, err := os.Stat(filepath.Join(root, "run"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("run mode %o", info.Mode().Perm())
	}
}

func TestAcquireLockAfterClose(t *testing.T) {
	root := t.TempDir()
	a, err := AcquireLock(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := AcquireLock(root)
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
}
