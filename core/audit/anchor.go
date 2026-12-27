package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"github.com/dlebee/credential-vault/core/statemac"
)

// anchor is the record of how far a log has been sealed: the sequence
// number and hash of the last head that was MACed, under a MAC of its
// own. It is kept beside the log's directory, not in it, so that emptying
// or replacing the directory leaves it. See the package documentation
// for what it does and does not show.
type anchor struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
	MAC  string `json:"mac"`
}

// maxAnchorBytes is far more than an anchor is.
const maxAnchorBytes = 4096

// anchorPath is the anchor's file: "<name>.anchor.json" in the folder the
// log's directory is in.
func (l *Log) anchorPath() string {
	return filepath.Join(filepath.Dir(filepath.Clean(l.dir)), l.name()+".anchor.json")
}

// The label differs from the head's, so a head's MAC is never an
// anchor's.
func (l *Log) anchorLabel() string { return "audit/" + l.name() + "/anchor" }

func anchorData(seq uint64, hash string) []byte {
	return statemac.Fields("anchor", strconv.FormatUint(seq, 10), hash)
}

// readAnchor reads and checks the anchor. The anchor is meaningful only
// with AnchorValid.
func (l *Log) readAnchor() (anchor, AnchorState) {
	f, err := os.OpenFile(l.anchorPath(), os.O_RDONLY|openGuard, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return anchor{}, AnchorMissing
		}
		return anchor{}, AnchorMismatch
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxAnchorBytes+1))
	f.Close()
	if err != nil || len(raw) > maxAnchorBytes {
		return anchor{}, AnchorMismatch
	}
	if l.keys == nil || !l.keys.HasKey() {
		return anchor{}, AnchorUnchecked
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var a anchor
	if err := dec.Decode(&a); err != nil || a.Seq == 0 || !isHexHash(a.Hash) || a.MAC == "" {
		return anchor{}, AnchorMismatch
	}
	switch err := l.keys.Check(l.anchorLabel(), anchorData(a.Seq, a.Hash), a.MAC); {
	case err == nil:
		return a, AnchorValid
	case errors.Is(err, statemac.ErrNoKey):
		return anchor{}, AnchorUnchecked
	default:
		return anchor{}, AnchorMismatch
	}
}

// writeAnchor records that the log is sealed up to seq. The file is
// synced before it takes the old one's place, so a crash leaves the old
// anchor or the new one and never half of one; the folder is not synced,
// because losing the newest anchor only leaves an older true one.
func (l *Log) writeAnchor(seq uint64, hash string) error {
	if l.keys == nil {
		return statemac.ErrNoKey
	}
	mac, err := l.keys.Sum(l.anchorLabel(), anchorData(seq, hash))
	if err != nil {
		return err
	}
	raw, err := marshalJSON(anchor{Seq: seq, Hash: hash, MAC: mac})
	if err != nil {
		return err
	}
	path := l.anchorPath()
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openGuard, 0o600)
	if err != nil {
		return err
	}
	err = writeFull(f, append(raw, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// shortOfAnchor holds a log against its valid anchor a. seq is the
// committed head (0 for an empty log), stored the MACed head it has or
// carries (nil for none) and headErr what checking that MAC gave; refs
// are the log's records in order. It returns nil when the log has
// everything the anchor says was sealed.
func (l *Log) shortOfAnchor(a anchor, seq uint64, stored *sealed, headErr error, refs []ref) *BrokenLink {
	br := func(reason BreakReason, detail string) *BrokenLink {
		return &BrokenLink{File: filepath.Base(l.anchorPath()), Line: 1, Seq: a.Seq, Reason: reason, Detail: detail}
	}
	upTo := "this log was sealed up to record " + strconv.FormatUint(a.Seq, 10)
	switch {
	case seq == 0:
		return br(BreakRemoved, upTo+" and is now empty")
	case stored == nil:
		return br(BreakEdited, upTo+" and its head now has no integrity check")
	case headErr != nil:
		return br(BreakEdited, upTo+" and its head's integrity check does not match")
	case stored.Seq < a.Seq:
		return br(BreakRemoved, fmt.Sprintf("%s and its head is now sealed at record %d, an earlier one", upTo, stored.Seq))
	case a.Seq > uint64(len(refs)) || refs[a.Seq-1].reason != "" || refs[a.Seq-1].rec.Seq != a.Seq || refs[a.Seq-1].rec.Hash != a.Hash:
		return br(BreakEdited, upTo+", and that record is not the one that was sealed")
	}
	return nil
}
