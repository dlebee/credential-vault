package sealer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeyFileRoundTrip(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CV_HOME", root)
	id := "aabbccddeeff00112233445566778899"
	handle := []byte("enclave-handle-bytes")
	pub := make([]byte, wrapPubLen)
	pub[0] = 0x04
	if err := writeKeyFile(id, "credential-vault", PolicyTouchID, handle, pub); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "sealer", id)
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	gotH, gotP, err := readKeyFile(id, "credential-vault")
	if err != nil {
		t.Fatal(err)
	}
	if string(gotH) != string(handle) || gotP[0] != 0x04 {
		t.Fatal("round trip mismatch")
	}
	if _, _, err := readKeyFile(id, "other"); err != errUnknownFile {
		t.Fatalf("label mismatch: %v", err)
	}
	if err := removeKeyFile(id, "credential-vault"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("file remains")
	}
}

func TestCheckIDRejectsPath(t *testing.T) {
	if err := checkID("../etc/passwd"); err == nil {
		t.Fatal("path accepted")
	}
	if err := checkID("not-hex"); err == nil {
		t.Fatal("non-hex accepted")
	}
}
