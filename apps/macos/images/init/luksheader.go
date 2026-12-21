package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

// readyLabel is written to the LUKS2 header's label once a first format
// has finished: luksFormat, open, mkfs and sync all succeeded.
const readyLabel = "cv-ready"

// luksInfo is what the LUKS2 header says, read without a key.
type luksInfo struct {
	luks2    bool // a LUKS2 header that parses
	keyslots int
	label    string
}

func readLUKS(r io.ReaderAt) luksInfo {
	var bin [72]byte
	if _, err := r.ReadAt(bin[:], 0); err != nil {
		return luksInfo{}
	}
	if !bytes.Equal(bin[:6], []byte{'L', 'U', 'K', 'S', 0xba, 0xbe}) || binary.BigEndian.Uint16(bin[6:8]) != 2 {
		return luksInfo{}
	}
	size := binary.BigEndian.Uint64(bin[8:16])
	if size <= 4096 || size > 4<<20 {
		return luksInfo{}
	}
	area := make([]byte, size-4096)
	if _, err := r.ReadAt(area, 4096); err != nil && !errors.Is(err, io.EOF) {
		return luksInfo{}
	}
	if i := bytes.IndexByte(area, 0); i >= 0 {
		area = area[:i]
	}
	var meta struct {
		Keyslots *map[string]json.RawMessage `json:"keyslots"`
	}
	if err := json.Unmarshal(area, &meta); err != nil || meta.Keyslots == nil {
		return luksInfo{}
	}
	label := bin[24:72]
	if i := bytes.IndexByte(label, 0); i >= 0 {
		label = label[:i]
	}
	return luksInfo{luks2: true, keyslots: len(*meta.Keyslots), label: string(label)}
}

// diskStep is what a first unlock must still do to the data disk.
type diskStep int

const (
	stepNone   diskStep = iota // formatted and marked: just open it
	stepFormat                 // luksFormat, then mkfs and mark
	stepCheck                  // open it and look for a filesystem
)

// planDisk decides from the header alone. isLUKS is cryptsetup's own
// answer: a disk it does not see as LUKS at all is new. A LUKS2 header
// with no keyslot is a luksFormat stopped before its key: nobody can open
// it and it never held data, so it is formatted again. A keyslot without
// the ready mark is either a disk from before the mark or a first boot
// stopped before mkfs finished: stepCheck tells them apart.
func planDisk(isLUKS bool, h luksInfo) diskStep {
	if !isLUKS {
		return stepFormat
	}
	if !h.luks2 {
		return stepNone // not ours to touch: let the open report it
	}
	if h.keyslots == 0 {
		return stepFormat
	}
	if h.label == readyLabel {
		return stepNone
	}
	return stepCheck
}

// hasExt4 reports whether r (the opened mapper device) starts with an ext
// superblock: the magic 0xEF53 at byte 1080.
func hasExt4(r io.ReaderAt) bool {
	var m [2]byte
	if _, err := r.ReadAt(m[:], 1080); err != nil {
		return false
	}
	return m[0] == 0x53 && m[1] == 0xef
}
