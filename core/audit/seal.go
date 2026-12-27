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
}

// Inspect is Verify with detail: it walks every segment, checks the chain
// against the committed head, and checks the head's MAC when the state
// key is in memory. A broken chain and a MAC that does not match are both
// returned as a [*BrokenLink]; the report is still filled in for a MAC
// mismatch. A head with no MAC is not an error: read HeadMAC and
// Authenticated.
func (l *Log) Inspect() (Report, error) {
	if l == nil {
		return Report{}, errors.New("audit: verify: nil log")
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	c, err := l.verify()
	if err != nil {
		return Report{}, err
	}
	rep := Report{Records: c.Seq, HeadMAC: HeadMACMissing}
	stored := sealed{Seq: c.Seq, Hash: c.Hash, MAC: c.MAC}
	if c.Sealed != nil {
		stored = *c.Sealed
	}
	if stored.MAC == "" {
		return rep, nil
	}
	err = statemac.ErrNoKey
	if l.keys != nil {
		err = l.check(stored)
	}
	switch {
	case errors.Is(err, statemac.ErrNoKey):
		rep.HeadMAC = HeadMACUnchecked
	case err != nil:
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
	return rep, nil
}

func (l *Log) headLabel() string { return "audit/" + l.name() + "/head" }

func headData(seq uint64, hash string) []byte {
	return statemac.Fields(strconv.FormatUint(seq, 10), hash)
}

// sum returns the MAC for a head, or "" when the state key is not in
// memory.
func (l *Log) sum(seq uint64, hash string) string {
	if l.keys == nil {
		return ""
	}
	mac, err := l.keys.Sum(l.headLabel(), headData(seq, hash))
	if err != nil {
		return ""
	}
	return mac
}

func (l *Log) check(s sealed) error {
	return l.keys.Check(l.headLabel(), headData(s.Seq, s.Hash), s.MAC)
}

// carried returns what a head written without a MAC keeps: the current
// head when it has a MAC, else what the current head carries.
func (l *Log) carried() *sealed {
	if l.mac != "" {
		return &sealed{Seq: l.seq, Hash: l.hash, MAC: l.mac}
	}
	return l.anchor
}

// unsealedNote returns the entry to write first when the state key is in
// memory and the current head is not covered by a MAC this process made
// or checked. It returns nil when there is nothing to say.
func (l *Log) unsealedNote() *appendReq {
	if l.keys == nil || !l.keys.HasKey() || l.seq == 0 {
		return nil
	}
	if l.mac != "" && l.checked {
		return nil
	}
	var from uint64
	fields := map[string]string{}
	if s := l.carried(); s != nil {
		var err error
		if !l.checked {
			err = l.check(*s)
		}
		switch {
		case errors.Is(err, statemac.ErrNoKey):
			return nil
		case err != nil:
			fields["head"] = "mismatch"
		default:
			l.checked = true
			if l.mac != "" {
				return nil
			}
			from = s.Seq
		}
	}
	fields["from"] = strconv.FormatUint(from+1, 10)
	fields["to"] = strconv.FormatUint(l.seq, 10)
	return l.own(KindUnsealed, fields)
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
