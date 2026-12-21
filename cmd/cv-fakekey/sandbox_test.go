//go:build fakes

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckRootRefusesRealAndForeignFolders(t *testing.T) {
	home := t.TempDir()
	real := []string{filepath.Join(home, ".cv"), filepath.Join(home, "Library"), home}
	for _, d := range real {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, root := range map[string]string{
		"real root":       real[0],
		"inside real":     filepath.Join(real[0], nameStart+"-x"),
		"wrong name":      filepath.Join(home, "other"),
		"relative":        nameStart,
		"home":            home,
		"holds real root": filepath.Join(home, nameStart),
	} {
		if name == "holds real root" {
			continue // a sibling folder of the real roots is fine; see the ok case
		}
		if err := checkRoot(root, real); err == nil {
			t.Errorf("%s: accepted %s", name, root)
		}
	}
	if err := checkRoot(filepath.Join(home, ".cache", nameStart), real); err != nil {
		t.Errorf("a good root was refused: %v", err)
	}
	link := filepath.Join(home, nameStart+"-link")
	if err := os.Symlink(real[0], link); err != nil {
		t.Fatal(err)
	}
	if err := checkRoot(link, real); err == nil {
		t.Error("a symlink to the real folder was accepted")
	}
}

func TestPrepareOnlyEmptiesItsOwnFolder(t *testing.T) {
	home := t.TempDir()
	foreign := filepath.Join(home, nameStart+"-foreign")
	os.MkdirAll(foreign, 0o700)
	os.WriteFile(filepath.Join(foreign, "keep.txt"), []byte("x"), 0o600)
	if err := prepare(foreign, nil); err == nil {
		t.Fatal("emptied a folder it did not make")
	}
	if _, err := os.Stat(filepath.Join(foreign, "keep.txt")); err != nil {
		t.Fatal("a foreign file was removed")
	}
	own := filepath.Join(home, nameStart)
	if err := prepare(own, nil); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(own, "stale"), []byte("x"), 0o600)
	if err := prepare(own, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(own, "stale")); err == nil {
		t.Fatal("stale data survived a new start")
	}
	if _, err := os.Stat(filepath.Join(own, markerName)); err != nil {
		t.Fatal("marker missing")
	}
}
