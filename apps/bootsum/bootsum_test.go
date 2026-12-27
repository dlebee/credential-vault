package bootsum

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func pin(name string, content []byte) string {
	sum := sha256.Sum256(content)
	return name + ":" + hex.EncodeToString(sum[:])
}

func TestDecide(t *testing.T) {
	kernel, initrd := []byte("kernel"), []byte("initramfs")
	value := pin("Image", kernel) + "," + pin("initramfs.gz", initrd)

	pins, err := Decide(value, true)
	if err != nil || len(pins) != 2 {
		t.Fatalf("pins %v, err %v", pins, err)
	}
	if err := pins.CheckBytes("Image", kernel); err != nil {
		t.Fatalf("matching kernel refused: %v", err)
	}
	if err := pins.CheckBytes("initramfs.gz", []byte("another initramfs")); !errors.Is(err, ErrMismatch) {
		t.Fatalf("changed initramfs: %v", err)
	}
	// A file the build never pinned is not booted either.
	if err := pins.CheckBytes("vmlinuz", kernel); !errors.Is(err, ErrNoPins) {
		t.Fatalf("unpinned file: %v", err)
	}

	// A packaged build with no digests refuses; a development build skips.
	if _, err := Decide("", true); !errors.Is(err, ErrNoPins) {
		t.Fatalf("packaged build with no pins: %v", err)
	}
	if pins, err := Decide("", false); err != nil || pins != nil {
		t.Fatalf("development build with no pins: %v, %v", pins, err)
	}
	// Digests linked into a development build are still enforced.
	if pins, err := Decide(value, false); err != nil || len(pins) != 2 {
		t.Fatalf("development build with pins: %v, %v", pins, err)
	}
}

func TestParseRefusesBadValues(t *testing.T) {
	good := pin("Image", []byte("k"))
	for _, value := range []string{
		"Image",
		"Image:abcd",
		"Image:" + "zz" + good[len("Image:")+2:],
		"a/b" + good[len("Image"):],
		good + "," + good,
		good + ",",
	} {
		if _, err := Parse(value); err == nil {
			t.Errorf("%q was accepted", value)
		}
	}
	if _, err := Decide("Image:nothex", false); err == nil {
		t.Error("a bad value was skipped in a development build")
	}
}
