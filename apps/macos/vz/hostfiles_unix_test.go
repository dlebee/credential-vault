//go:build unix

package vz

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// returnsSoon fails the test when do has not returned in time: a pipe put
// where a file is expected must not hold a start up.
func returnsSoon(t *testing.T, what string, do func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- do() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: still waiting on a pipe nobody reads", what)
		return nil
	}
}

// Another program of the same user can put a pipe or a link where the
// console log goes. The start neither waits on it nor writes through it.
func TestConsoleLogIsOnlyARegularFile(t *testing.T) {
	dir := t.TempDir()

	pipe := filepath.Join(dir, "pipe.console.log")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skip("no named pipes here:", err)
	}
	err := returnsSoon(t, "console log", func() error {
		lg, err := openBoundLog(pipe, 64)
		if err == nil {
			lg.Close()
		}
		return err
	})
	if err == nil {
		t.Fatal("a pipe was taken as the console log")
	}

	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.console.log")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if lg, err := openBoundLog(link, 64); err == nil {
		lg.Close()
		t.Fatal("the console log followed a link")
	}
	if got, _ := os.ReadFile(target); string(got) != "kept" {
		t.Fatalf("the link's target was written: %q", got)
	}
}

// The same for the two files beside the console log: the disk and the
// mark of a new disk.
func TestDiskFilesAreOnlyRegularFiles(t *testing.T) {
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.img")
	if err := syscall.Mkfifo(disk, 0o600); err != nil {
		t.Skip("no named pipes here:", err)
	}
	err := returnsSoon(t, "disk", func() error {
		_, err := ensureDisk(disk, 1<<20)
		return err
	})
	if err == nil {
		t.Fatal("a pipe was taken as the disk")
	}

	disk = filepath.Join(dir, "other.img")
	if err := syscall.Mkfifo(newMarkPath(disk), 0o600); err != nil {
		t.Fatal(err)
	}
	err = returnsSoon(t, "new-disk mark", func() error {
		_, err := ensureDisk(disk, 1<<20)
		return err
	})
	if err == nil {
		t.Fatal("a pipe was taken as the new-disk mark")
	}
}
