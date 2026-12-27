//go:build vmtest && darwin && cgo

package vz_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/macos/vz"
	"github.com/dlebee/credential-vault/core/ports/vm"
)

// startDisk boots a vault on the disk in dir with key, and returns the
// machine or the error of the start.
func startDisk(t *testing.T, dir string, key []byte) (*vz.Machine, error) {
	t.Helper()
	h := vz.New(vz.Config{Images: imagesDir(t), LogDir: dir, DiskBytes: 64 << 20})
	got, err := h.Create(context.Background(), vm.Spec{
		Vault: "prod", MemoryMB: 512, CPUs: 1,
		DiskPath: filepath.Join(dir, "disk.img"), DiskKey: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := got.(*vz.Machine)
	ln, err := m.Listen(vm.EgressPort)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := m.Start(ctx); err != nil {
		return nil, err
	}
	return m, nil
}

func stopDisk(t *testing.T, m *vz.Machine) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
}

func diskKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

// A new vault's disk is formatted at its first unlock and opens again at
// the next one, when the host no longer says the vault is new.
func TestVaultDiskFormatsOnceAndReopens(t *testing.T) {
	dir := t.TempDir()
	key := diskKey(t)
	mark := filepath.Join(dir, "disk.img.new")

	m, err := startDisk(t, dir, key)
	if err != nil {
		dumpConsole(t, dir)
		t.Fatal(err)
	}
	if st := agentStatus(t, m); !st.Unlocked {
		t.Fatalf("status %+v", st)
	}
	if _, err := os.Stat(mark); !os.IsNotExist(err) {
		t.Fatalf("the disk is still marked new after its first unlock: %v", err)
	}
	stopDisk(t, m)
	before := headerOf(t, dir)

	m, err = startDisk(t, dir, key)
	if err != nil {
		dumpConsole(t, dir)
		t.Fatalf("second unlock: %v", err)
	}
	if st := agentStatus(t, m); !st.Unlocked {
		t.Fatalf("status %+v", st)
	}
	stopDisk(t, m)
	if !bytes.Equal(before, headerOf(t, dir)) {
		t.Fatal("the header changed at the second unlock: the disk was formatted again")
	}

	// Another key does not open it, and does not format it.
	if _, err := startDisk(t, dir, diskKey(t)); err == nil {
		t.Fatal("the disk opened with another key")
	}
	if !bytes.Equal(before, headerOf(t, dir)) {
		t.Fatal("the header changed after a wrong key")
	}

	// Without its file the used vault stays locked and nothing is made in
	// its place. With the file back it opens.
	disk := filepath.Join(dir, "disk.img")
	if err := os.Rename(disk, disk+".away"); err != nil {
		t.Fatal(err)
	}
	if _, err := startDisk(t, dir, bytes.Clone(key)); err == nil || !strings.Contains(err.Error(), "missing or empty") {
		t.Fatalf("start without the disk: %v", err)
	}
	if _, err := os.Stat(disk); !os.IsNotExist(err) {
		t.Fatalf("a disk was made in place of the missing one: %v", err)
	}
	if err := os.Rename(disk+".away", disk); err != nil {
		t.Fatal(err)
	}
	m, err = startDisk(t, dir, bytes.Clone(key))
	if err != nil {
		dumpConsole(t, dir)
		t.Fatalf("with the disk back: %v", err)
	}
	stopDisk(t, m)
}

func headerOf(t *testing.T, dir string) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "disk.img"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b := make([]byte, 1<<20)
	if _, err := f.ReadAt(b, 0); err != nil {
		t.Fatal(err)
	}
	return b
}

// A disk with no header that the host does not call new is not formatted:
// the unlock fails and the disk is left as it was.
func TestVaultDiskWithoutHeaderIsNotFormatted(t *testing.T) {
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.img")
	f, err := os.OpenFile(disk, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(64 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()

	_, err = startDisk(t, dir, diskKey(t))
	if err == nil || !strings.Contains(err.Error(), "not new") {
		dumpConsole(t, dir)
		t.Fatalf("start: %v", err)
	}
	if !bytes.Equal(headerOf(t, dir), make([]byte, 1<<20)) {
		t.Fatal("the disk was written to")
	}
}

// A header rewritten on the host to store the data in the clear, with the
// ready mark taken off, is refused: nothing is opened, formatted or
// mounted.
func TestVaultDiskRewrittenHeaderIsRefused(t *testing.T) {
	dir := t.TempDir()
	key := diskKey(t)
	m, err := startDisk(t, dir, key)
	if err != nil {
		dumpConsole(t, dir)
		t.Fatal(err)
	}
	stopDisk(t, m)

	disk := filepath.Join(dir, "disk.img")
	f, err := os.OpenFile(disk, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	var bin [4096]byte
	if _, err := f.ReadAt(bin[:], 0); err != nil {
		t.Fatal(err)
	}
	size := int64(binary.BigEndian.Uint64(bin[8:16]))
	if string(bin[:4]) != "LUKS" || size < 16384 || size > 4<<20 {
		t.Fatalf("no LUKS2 header after the first unlock (size %d)", size)
	}
	for _, off := range []int64{0, size} {
		hdr := make([]byte, size)
		if _, err := f.ReadAt(hdr, off); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(hdr[4096:], []byte(`"aes-xts-plain64"`)) {
			t.Fatal("the header does not name the vault's cipher")
		}
		copy(hdr[4096:], bytes.ReplaceAll(hdr[4096:], []byte(`"aes-xts-plain64"`), []byte(`"cipher_null-ecb"`)))
		clear(hdr[24:72])   // the ready mark
		clear(hdr[448:512]) // the checksum, made again below
		sum := sha256.Sum256(hdr)
		copy(hdr[448:], sum[:])
		if _, err := f.WriteAt(hdr, off); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	rewritten := headerOf(t, dir)

	_, err = startDisk(t, dir, key)
	if err == nil || !strings.Contains(err.Error(), "header is refused") {
		dumpConsole(t, dir)
		t.Fatalf("start with a rewritten header: %v", err)
	}
	if !bytes.Equal(rewritten, headerOf(t, dir)) {
		t.Fatal("the disk was written to")
	}
}
