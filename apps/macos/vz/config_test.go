package vz

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/vm"
)

func TestFindImages(t *testing.T) {
	dir := t.TempDir()
	if _, err := findImages(dir, "arm64"); err == nil {
		t.Fatal("empty dir")
	}
	if err := os.WriteFile(filepath.Join(dir, "Image"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "initramfs.gz"), []byte("i"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := findImages(dir, "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got.Kernel) != "Image" || filepath.Base(got.Initrd) != "initramfs.gz" {
		t.Fatalf("%+v", got)
	}

	sub := t.TempDir()
	if err := os.Mkdir(filepath.Join(sub, "amd64"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "amd64", "vmlinuz"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "amd64", "initramfs.gz"), []byte("i"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = findImages(sub, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Kernel, "amd64") {
		t.Fatalf("%+v", got)
	}
}

func TestKernelCmdlineOmitsKey(t *testing.T) {
	line, err := kernelCmdline("prod")
	if err != nil {
		t.Fatal(err)
	}
	if line != "console=hvc0 quiet cv.vault=prod" {
		t.Fatalf("%q", line)
	}
	if strings.Contains(line, "key") {
		t.Fatal("command line mentions a key")
	}
	if _, err := kernelCmdline("Prod"); err == nil {
		t.Fatal("uppercase vault")
	}
	if _, err := kernelCmdline("prod key=secret"); err == nil {
		t.Fatal("space in vault")
	}
}

func TestEnsureDiskSparse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "disk.img")
	made, err := ensureDisk(path, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !made {
		t.Fatal("a created disk was not reported as new")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != 2<<20 {
		t.Fatalf("size %d", st.Size())
	}
	if err := noteUsedDisk(path); err != nil {
		t.Fatal(err)
	}
	// Growing a disk that already had a size does not make it new.
	if made, err := ensureDisk(path, 4<<20); err != nil || made {
		t.Fatalf("made %v, err %v", made, err)
	}
	st, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != 4<<20 {
		t.Fatalf("smaller disk not grown: %d", st.Size())
	}
	if made, err := ensureDisk(path, 2<<20); err != nil || made {
		t.Fatalf("made %v, err %v", made, err)
	}
	st, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != 4<<20 {
		t.Fatalf("disk shrunk to %d", st.Size())
	}
}

// The engine leaves an empty placeholder at vault creation. The first
// unlock must grow it, or luksFormat finds a 0-byte /dev/vda.
func TestEnsureDiskGrowsEmptyPlaceholder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disk.img")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	made, err := ensureDisk(path, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !made {
		t.Fatal("the empty placeholder was not reported as a new disk")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != 8<<20 {
		t.Fatalf("placeholder size %d", st.Size())
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
}

const testDisk = 4 << 20

// ensure readies the disk as a start does and reports whether it is new.
func ensure(t *testing.T, disk string) (isNew bool, err error) {
	t.Helper()
	isNew, err = ensureDisk(disk, testDisk)
	if err != nil {
		return false, err
	}
	if st, err := os.Stat(disk); err != nil || st.Size() != testDisk {
		t.Fatalf("size: %v, %v", st, err)
	}
	return isNew, nil
}

// The guest formats a disk only while the host says the vault is new: from
// the start that makes the disk until an unlock has finished.
func TestDiskIsNewUntilItWasUnlocked(t *testing.T) {
	disk := filepath.Join(t.TempDir(), "disk.img")
	if err := os.WriteFile(disk, nil, 0o600); err != nil { // as the engine makes it
		t.Fatal(err)
	}
	for range 2 { // the first start may stop before the unlock
		if isNew, err := ensure(t, disk); err != nil || !isNew {
			t.Fatalf("before the first unlock: new %v, %v", isNew, err)
		}
	}
	if err := noteUsedDisk(disk); err != nil {
		t.Fatal(err)
	}
	if isNew, err := ensure(t, disk); err != nil || isNew {
		t.Fatalf("after it: new %v, %v", isNew, err)
	}
	// A new-disk mark put back by hand does not get a used disk formatted.
	if err := os.WriteFile(newMarkPath(disk), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if isNew, err := ensure(t, disk); err != nil || isNew {
		t.Fatalf("with both marks: new %v, %v", isNew, err)
	}
}

// A start that stops right after it marked the disk, before the disk grew.
func TestDiskMarkedButNotGrown(t *testing.T) {
	disk := filepath.Join(t.TempDir(), "disk.img")
	if err := errors.Join(os.WriteFile(disk, nil, 0o600), writeMark(newMarkPath(disk))); err != nil {
		t.Fatal(err)
	}
	if isNew, err := ensure(t, disk); err != nil || !isNew {
		t.Fatalf("new %v, %v", isNew, err)
	}
}

// The mark is there before the disk grows: with no mark possible, the disk
// stays empty, and the next start still finds a new one.
func TestDiskDoesNotGrowUnmarked(t *testing.T) {
	disk := filepath.Join(t.TempDir(), "disk.img")
	if err := errors.Join(os.WriteFile(disk, nil, 0o600), os.Mkdir(newMarkPath(disk), 0o700)); err != nil {
		t.Fatal(err)
	}
	if _, err := ensure(t, disk); err == nil {
		t.Fatal("opened without its mark")
	}
	if st, err := os.Stat(disk); err != nil || st.Size() != 0 {
		t.Fatalf("the disk grew: %v, %v", st, err)
	}
}

func TestUsedDiskThatIsGone(t *testing.T) {
	disk := filepath.Join(t.TempDir(), "disk.img")
	if _, err := ensure(t, disk); err != nil {
		t.Fatal(err)
	}
	if err := noteUsedDisk(disk); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(disk); err != nil {
		t.Fatal(err)
	}
	if _, err := ensure(t, disk); !errors.Is(err, errDiskGone) {
		t.Fatalf("a deleted disk: %v", err)
	}
	if _, err := os.Stat(disk); !os.IsNotExist(err) {
		t.Fatalf("a file was made in its place: %v", err)
	}
	if err := os.WriteFile(disk, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ensure(t, disk); !errors.Is(err, errDiskGone) {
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
	if isNew, err := ensure(t, disk); err != nil || isNew {
		t.Fatalf("new %v, %v", isNew, err)
	}
}

func TestConfigDefaults(t *testing.T) {
	var c Config
	if c.diskBytes() != DefaultDiskBytes {
		t.Fatal(c.diskBytes())
	}
	if c.consoleMax() != DefaultConsoleMax {
		t.Fatal(c.consoleMax())
	}
	c.DiskBytes = 8 << 20
	c.ConsoleMax = 4096
	if c.diskBytes() != 8<<20 || c.consoleMax() != 4096 {
		t.Fatal("overrides")
	}
}

func TestConsolePath(t *testing.T) {
	p := consolePath(Config{}, "prod", "/tmp/vaults/prod/disk.img")
	if p != "/tmp/vaults/prod/prod.console.log" {
		t.Fatalf("%s", p)
	}
	p = consolePath(Config{LogDir: "/tmp/logs"}, "prod", "/tmp/vaults/prod/disk.img")
	if p != "/tmp/logs/prod.console.log" {
		t.Fatalf("%s", p)
	}
}

func TestCreateRejectsWithoutBoot(t *testing.T) {
	h := New(Config{Images: t.TempDir()})
	_, err := h.Create(t.Context(), vm.Spec{})
	if err == nil {
		t.Fatal("empty spec")
	}
}
