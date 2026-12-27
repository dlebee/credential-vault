package vz

import (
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

// The guest formats a disk only while the host says the vault is new: from
// the start that made the disk until an unlock has finished.
func TestNewDiskMark(t *testing.T) {
	disk := filepath.Join(t.TempDir(), "disk.img")
	if isNew, err := noteNewDisk(disk, false); err != nil || isNew {
		t.Fatalf("a disk nobody made is new: %v, %v", isNew, err)
	}
	if isNew, err := noteNewDisk(disk, true); err != nil || !isNew {
		t.Fatalf("made disk: %v, %v", isNew, err)
	}
	// A first unlock that was stopped: the next start still says new.
	if isNew, err := noteNewDisk(disk, false); err != nil || !isNew {
		t.Fatalf("after a stopped first unlock: %v, %v", isNew, err)
	}
	clearNewDisk(disk)
	if isNew, err := noteNewDisk(disk, false); err != nil || isNew {
		t.Fatalf("after a finished unlock: %v, %v", isNew, err)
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
