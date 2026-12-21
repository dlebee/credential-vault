package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

// luksUnfinished reports whether the device holds a LUKS2 header with no
// keyslot: what luksFormat leaves when it is stopped after writing the
// header and before the key (the VM was stopped during the first unlock).
// Such a disk can never be opened by anyone, so formatting it again loses
// nothing. Anything else (a keyslot, another format, a header that does not
// parse) is reported as finished, and the disk is left alone.
func luksUnfinished(r io.ReaderAt) bool {
	var bin [16]byte
	if _, err := r.ReadAt(bin[:], 0); err != nil {
		return false
	}
	if !bytes.Equal(bin[:6], []byte{'L', 'U', 'K', 'S', 0xba, 0xbe}) || binary.BigEndian.Uint16(bin[6:8]) != 2 {
		return false
	}
	size := binary.BigEndian.Uint64(bin[8:16])
	if size <= 4096 || size > 4<<20 {
		return false
	}
	area := make([]byte, size-4096)
	if _, err := r.ReadAt(area, 4096); err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	if i := bytes.IndexByte(area, 0); i >= 0 {
		area = area[:i]
	}
	var meta struct {
		Keyslots *map[string]json.RawMessage `json:"keyslots"`
	}
	if err := json.Unmarshal(area, &meta); err != nil || meta.Keyslots == nil {
		return false
	}
	return len(*meta.Keyslots) == 0
}
