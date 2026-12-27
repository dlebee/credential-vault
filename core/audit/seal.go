package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"github.com/dlebee/credential-vault/core/statemac"
)

// HeadMAC is what [Log.Inspect] found about the MAC stored with the head.
type HeadMAC string

const (
	// HeadMACValid means the head's MAC matches: every record is covered.
	HeadMACValid HeadMAC = "valid"
	// HeadMACMissing means the head has no MAC of its own: it was
	// written without the state key, or before heads had MACs.
	HeadMACMissing HeadMAC = "missing"
	// HeadMACMismatch means a stored MAC does not match. Inspect and
	// Verify fail.
	HeadMACMismatch HeadMAC = "mismatch"
	// HeadMACUnchecked means a MAC is stored and the state key is not
	// in memory (or the log was opened without [WithKeys]).
	HeadMACUnchecked HeadMAC = "unchecked"
)

// AnchorState is what [Log.Inspect] found about the log's anchor: the
// record, kept beside the log's directory, of how far it has been sealed.
type AnchorState string

const (
	// AnchorValid means the anchor checks out and the log agrees with it.
	AnchorValid AnchorState = "valid"
	// AnchorMissing means there is no anchor: the log was never sealed
	// by a build that writes one, or the file was deleted.
	AnchorMissing AnchorState = "missing"
	// AnchorMismatch means an anchor is there and is not one this
	// installation's key made. It is treated as no anchor.
	AnchorMismatch AnchorState = "mismatch"
	// AnchorUnchecked means an anchor is there and the state key is not
	// in memory (or the log was opened without [WithKeys]).
	AnchorUnchecked AnchorState = "unchecked"
)

// Report is the result of [Log.Inspect].
type Report struct {
	// Records is the sequence number of the committed head.
	Records uint64
	// Authenticated is the last sequence number covered by a MAC that
	// was checked and matches. Records after it were written without
	// the state key, or by something else. It is 0 when no MAC could be
	// checked.
	Authenticated uint64
	// HeadMAC is the state of the MAC stored with the head.
	HeadMAC HeadMAC
	// Anchor is the state of the log's anchor, and Sealed the sequence
	// number it names when it is valid.
	Anchor AnchorState
	Sealed uint64
}

// Inspect is Verify with detail: it walks every segment, checks the chain
// against the committed head, and, when the state key is in memory,
// checks the head's MAC and holds the log against its anchor. A broken
// chain, a MAC that does not match and a log that falls short of a valid
// anchor are all returned as a [*BrokenLink]; the report is still filled
// in for the last two. A head with no MAC on a log that has no valid
// anchor is not an error: read HeadMAC and Authenticated.
func (l *Log) Inspect() (Report, error) {
	if l == nil {
		return Report{}, errors.New("audit: verify: nil log")
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	c, refs, err := l.verifyRefs()
	if err != nil {
		return Report{}, err
	}
	rep := Report{Records: c.Seq, HeadMAC: HeadMACMissing}
	a, state := l.readAnchor()
	rep.Anchor = state
	if state == AnchorValid {
		rep.Sealed = a.Seq
	}
	var stored *sealed
	switch {
	case c.Sealed != nil:
		stored = c.Sealed
	case c.MAC != "":
		stored = &sealed{Seq: c.Seq, Hash: c.Hash, MAC: c.MAC, Prev: c.Prev}
	}
	var headErr error
	if stored != nil {
		headErr = statemac.ErrNoKey
		if l.keys != nil {
			headErr = l.check(*stored)
		}
		switch {
		case errors.Is(headErr, statemac.ErrNoKey):
			rep.HeadMAC = HeadMACUnchecked
		case headErr != nil:
			rep.HeadMAC = HeadMACMismatch
			return rep, &BrokenLink{
				File: headFile, Line: 1, Seq: stored.Seq,
				Reason: BreakEdited, Detail: "head integrity check does not match",
			}
		default:
			rep.Authenticated = stored.Seq
			if c.Sealed == nil {
				rep.HeadMAC = HeadMACValid
			}
		}
	}
	if state == AnchorValid {
		if br := l.shortOfAnchor(a, c.Seq, stored, headErr, refs); br != nil {
			return rep, br
		}
	}
	return rep, nil
}

func (l *Log) headLabel() string { return "audit/" + l.name() + "/head" }

// headData is what a head's MAC covers. prev is nil for a head MACed
// before MACs were bound to the head sealed before them.
func headData(seq uint64, hash string, prev *uint64) []byte {
	if prev == nil {
		return statemac.Fields(strconv.FormatUint(seq, 10), hash)
	}
	return statemac.Fields("2", strconv.FormatUint(seq, 10), hash, strconv.FormatUint(*prev, 10))
}

// sum returns the MAC for a head sealed after the head with sequence
// number prev, or "" when the state key is not in memory.
func (l *Log) sum(seq uint64, hash string, prev uint64) string {
	if l.keys == nil {
		return ""
	}
	mac, err := l.keys.Sum(l.headLabel(), headData(seq, hash, &prev))
	if err != nil {
		return ""
	}
	return mac
}

func (l *Log) check(s sealed) error {
	if s.MAC == "" {
		return statemac.ErrMismatch
	}
	return l.keys.Check(l.headLabel(), headData(s.Seq, s.Hash, s.Prev), s.MAC)
}

// carried returns what a head written without a MAC keeps: the current
// head when it has a MAC, else what the current head carries.
func (l *Log) carried() *sealed {
	if l.mac != "" {
		return &sealed{Seq: l.seq, Hash: l.hash, MAC: l.mac, Prev: l.macPrev}
	}
	return l.lastSeal
}

// sealCheck runs before an append made with the state key in memory when
// the current head is not covered by a MAC this process made or checked.
// It holds the log against its anchor, and returns the [KindUnsealed]
// entry to write first, nil when there is nothing to say. An error means
// the log falls short of a valid anchor: nothing is written, now or
// later.
func (l *Log) sealCheck() (*appendReq, error) {
	if l.keys == nil || !l.keys.HasKey() {
		return nil, nil
	}
	if l.mac != "" && l.checked {
		return nil, nil
	}
	s := l.carried()
	var headErr error
	if s != nil && !l.checked {
		headErr = l.check(*s)
		if errors.Is(headErr, statemac.ErrNoKey) {
			return nil, nil
		}
	}
	state := AnchorValid
	if !l.anchorOK {
		var a anchor
		a, state = l.readAnchor()
		switch state {
		case AnchorUnchecked:
			return nil, nil // the key went away between two lines
		case AnchorValid:
			var refs []ref
			if l.seq > 0 {
				segs, err := loadSegments(l.dir)
				if err != nil {
					return nil, err
				}
				refs = collectRefs(segs)
			}
			if br := l.shortOfAnchor(a, l.seq, s, headErr, refs); br != nil {
				return nil, br
			}
			l.anchorOK = true
		}
	}
	fields := map[string]string{}
	if state != AnchorValid {
		fields["anchor"] = string(state)
	}
	if l.seq == 0 {
		// A new log. An anchor that does not check out beside it is
		// worth a line; no anchor at all is how every log starts.
		if state == AnchorMismatch {
			return l.own(KindUnsealed, fields), nil
		}
		return nil, nil
	}
	var from uint64
	switch {
	case s == nil:
		l.prevSeal = 0
	case headErr != nil:
		l.prevSeal = 0
		fields["head"] = "mismatch"
	default:
		l.checked = true
		l.prevSeal = s.Seq
		if l.mac != "" {
			// The head is sealed and nothing was written since. A
			// head from a build that writes anchors, with its anchor
			// gone, is said; the anchor is written again either way.
			if state != AnchorValid && l.macPrev != nil {
				return l.own(KindUnsealed, fields), nil
			}
			return nil, nil
		}
		from = s.Seq
	}
	fields["from"] = strconv.FormatUint(from+1, 10)
	fields["to"] = strconv.FormatUint(l.seq, 10)
	return l.own(KindUnsealed, fields), nil
}

// dropStray removes the bytes past the committed head of the current
// segment, now size bytes long, when they are one cut-off line: they
// follow a whole line and hold no line end. It returns how many bytes it
// removed. Anything else is refused and left as it is.
func (l *Log) dropStray(size int64) (int64, error) {
	extra := size - l.size
	if l.size <= 0 || extra <= 0 || extra > maxRecordBytes {
		return 0, errors.New("audit: append: the bytes past the committed head cannot be repaired")
	}
	path := filepath.Join(l.dir, l.file)
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	buf := make([]byte, extra+1)
	_, err = f.ReadAt(buf, l.size-1)
	f.Close()
	if err != nil {
		return 0, err
	}
	if buf[0] != '\n' || bytes.IndexByte(buf[1:], '\n') >= 0 {
		return 0, errors.New("audit: append: whole lines were added past the committed head")
	}
	if err := truncateFile(l.dir, path, l.size); err != nil {
		return 0, err
	}
	return extra, nil
}
