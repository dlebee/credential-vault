package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func luks2(version uint16, size uint64, meta string) *bytes.Reader {
	img := make([]byte, 16384)
	copy(img, []byte{'L', 'U', 'K', 'S', 0xba, 0xbe})
	binary.BigEndian.PutUint16(img[6:8], version)
	binary.BigEndian.PutUint64(img[8:16], size)
	copy(img[4096:], meta)
	return bytes.NewReader(img)
}

func TestLuksUnfinished(t *testing.T) {
	cases := []struct {
		name string
		r    *bytes.Reader
		want bool
	}{
		// What the stopped first unlock left: a header, no keyslot.
		{"no keyslot", luks2(2, 16384, `{"keyslots":{},"tokens":{},"segments":{"0":{}},"digests":{"0":{}}}`), true},
		{"a keyslot", luks2(2, 16384, `{"keyslots":{"0":{"type":"luks2"}},"segments":{"0":{}}}`), false},
		{"no keyslots field", luks2(2, 16384, `{"segments":{"0":{}}}`), false},
		{"bad json", luks2(2, 16384, `{"keyslots":`), false},
		{"luks1", luks2(1, 16384, `{"keyslots":{}}`), false},
		{"size too small", luks2(2, 4096, `{"keyslots":{}}`), false},
		{"size too large", luks2(2, 8<<20, `{"keyslots":{}}`), false},
		{"not luks", bytes.NewReader(make([]byte, 16384)), false},
		{"short", bytes.NewReader([]byte("LUKS")), false},
	}
	for _, c := range cases {
		if got := luksUnfinished(c.r); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
