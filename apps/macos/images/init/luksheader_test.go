package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func luks2(version uint16, size uint64, label, meta string) *bytes.Reader {
	img := make([]byte, 16384)
	copy(img, []byte{'L', 'U', 'K', 'S', 0xba, 0xbe})
	binary.BigEndian.PutUint16(img[6:8], version)
	binary.BigEndian.PutUint64(img[8:16], size)
	copy(img[24:72], label)
	copy(img[4096:], meta)
	return bytes.NewReader(img)
}

const (
	noSlot  = `{"keyslots":{},"tokens":{},"segments":{"0":{}},"digests":{"0":{}}}`
	oneSlot = `{"keyslots":{"0":{"type":"luks2"}},"segments":{"0":{}}}`
)

func TestPlanDisk(t *testing.T) {
	cases := []struct {
		name   string
		isLUKS bool
		r      *bytes.Reader
		want   diskStep
	}{
		{"new disk", false, bytes.NewReader(make([]byte, 16384)), stepFormat},
		// Cut off inside luksFormat: a header, no key.
		{"no keyslot", true, luks2(2, 16384, "", noSlot), stepFormat},
		// Cut off after the keyslot, before mkfs finished: no mark.
		{"keyslot, no mark", true, luks2(2, 16384, "", oneSlot), stepCheck},
		{"finished", true, luks2(2, 16384, readyLabel, oneSlot), stepNone},
		{"other label", true, luks2(2, 16384, "something", oneSlot), stepCheck},
		{"bad json is left alone", true, luks2(2, 16384, "", `{"keyslots":`), stepNone},
		{"luks1 is left alone", true, luks2(1, 16384, "", noSlot), stepNone},
		{"size too small is left alone", true, luks2(2, 4096, "", noSlot), stepNone},
		{"size too large is left alone", true, luks2(2, 8<<20, "", noSlot), stepNone},
	}
	for _, c := range cases {
		if got := planDisk(c.isLUKS, readLUKS(c.r)); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// After the open, a filesystem means an older finished disk (mark it); none
// means mkfs never finished (make it). Only the ext magic decides.
func TestHasExt4(t *testing.T) {
	img := make([]byte, 4096)
	if hasExt4(bytes.NewReader(img)) {
		t.Fatal("zeroed device has a filesystem")
	}
	img[1080], img[1081] = 0x53, 0xef
	if !hasExt4(bytes.NewReader(img)) {
		t.Fatal("ext superblock not found")
	}
	if hasExt4(bytes.NewReader(img[:1000])) {
		t.Fatal("short device has a filesystem")
	}
}
