//go:build windows

package whp

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const testDisk = 4 << 20

// open opens the disk, reports whether it is new, and closes it.
func open(t *testing.T, disk string) (isNew bool, err error) {
	t.Helper()
	f, isNew, err := openDisk(disk, testDisk)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.Size() != testDisk {
		t.Fatalf("size: %v, %v", st, err)
	}
	return isNew, nil
}

func TestDiskIsNewUntilItWasUnlocked(t *testing.T) {
	disk := filepath.Join(t.TempDir(), "disk.img")
	if err := os.WriteFile(disk, nil, 0o600); err != nil { // as the engine makes it
		t.Fatal(err)
	}
	for range 2 { // the first start may stop before the unlock
		if isNew, err := open(t, disk); err != nil || !isNew {
			t.Fatalf("before the first unlock: new %v, %v", isNew, err)
		}
	}
	if err := noteUsedDisk(disk); err != nil {
		t.Fatal(err)
	}
	if isNew, err := open(t, disk); err != nil || isNew {
		t.Fatalf("after it: new %v, %v", isNew, err)
	}
	// A new-disk mark put back by hand does not get a used disk formatted.
	if err := os.WriteFile(newMarkPath(disk), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if isNew, err := open(t, disk); err != nil || isNew {
		t.Fatalf("with both marks: new %v, %v", isNew, err)
	}
}

// A start that stops right after it marked the disk, before the disk grew.
func TestDiskMarkedButNotGrown(t *testing.T) {
	disk := filepath.Join(t.TempDir(), "disk.img")
	if err := errors.Join(os.WriteFile(disk, nil, 0o600), writeMark(newMarkPath(disk))); err != nil {
		t.Fatal(err)
	}
	if isNew, err := open(t, disk); err != nil || !isNew {
		t.Fatalf("new %v, %v", isNew, err)
	}
}

// The mark is there before the disk grows: with no mark possible, the disk
// stays empty, and the next start still finds a new one.
func TestDiskDoesNotGrowUnmarked(t *testing.T) {
	disk := filepath.Join(t.TempDir(), "disk.img")
	if err := os.Mkdir(newMarkPath(disk), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, disk); err == nil {
		t.Fatal("opened without its mark")
	}
	if st, err := os.Stat(disk); err != nil || st.Size() != 0 {
		t.Fatalf("the disk grew: %v, %v", st, err)
	}
}

func TestUsedDiskThatIsGone(t *testing.T) {
	disk := filepath.Join(t.TempDir(), "disk.img")
	if _, err := open(t, disk); err != nil {
		t.Fatal(err)
	}
	if err := noteUsedDisk(disk); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(disk); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, disk); !errors.Is(err, errDiskGone) {
		t.Fatalf("a deleted disk: %v", err)
	}
	if _, err := os.Stat(disk); !os.IsNotExist(err) {
		t.Fatalf("a file was made in its place: %v", err)
	}
	if err := os.WriteFile(disk, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, disk); !errors.Is(err, errDiskGone) {
		t.Fatalf("an emptied disk: %v", err)
	}
}

// A vault from before the used mark: its disk is not new, and is marked at
// its next unlock.
func TestDiskFromBeforeTheUsedMark(t *testing.T) {
	disk := filepath.Join(t.TempDir(), "disk.img")
	if err := errors.Join(os.WriteFile(disk, nil, 0o600), os.Truncate(disk, testDisk)); err != nil {
		t.Fatal(err)
	}
	if isNew, err := open(t, disk); err != nil || isNew {
		t.Fatalf("new %v, %v", isNew, err)
	}
}
