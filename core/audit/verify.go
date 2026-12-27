package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Verify walks every segment and checks the chain against the committed head.
// It returns nil when the chain is intact. The first broken link is
// returned as a [*BrokenLink]. A read error is returned as a plain error.
// A head MAC that does not match is a broken link too; see [Log.Inspect]
// for what the MAC covers.
func (l *Log) Verify() error {
	_, err := l.Inspect()
	return err
}

// verify checks the chain and the shape of the head. It does not check
// MACs. It returns the committed head, zero for an empty log.
func (l *Log) verify() (commit, error) {
	c, _, err := l.verifyRefs()
	return c, err
}

// verifyRefs is verify that also returns the records it walked, in
// order: after a nil error, record n is refs[n-1].
func (l *Log) verifyRefs() (commit, []ref, error) {
	segs, err := loadSegments(l.dir)
	if err != nil {
		return commit{}, nil, fmt.Errorf("audit: verify: %w", err)
	}
	refs := collectRefs(segs)
	c, err := l.verifyWith(refs)
	if err != nil {
		return commit{}, nil, err
	}
	return c, refs, nil
}

func (l *Log) verifyWith(refs []ref) (commit, error) {
	none := commit{}

	prev := genesis
	var expect uint64 = 1
	for i, r := range refs {
		if r.reason != "" {
			seq := r.rec.Seq
			if seq == 0 {
				seq = expect
			}
			return none, &BrokenLink{
				Seq: seq, File: r.file, Line: r.line,
				Reason: r.reason, Detail: r.detail,
			}
		}
		if r.rec.Seq != expect || r.rec.Prev != prev {
			return none, linkageBreak(refs, i, expect, prev)
		}
		prev = r.rec.Hash
		expect++
	}

	c, ok, err := readCommit(l.dir)
	if err != nil {
		if errors.Is(err, errBadHead) {
			return none, &BrokenLink{
				File: headFile, Line: 1,
				Reason: BreakEdited, Detail: "head is not a valid commit",
			}
		}
		return none, fmt.Errorf("audit: verify: %w", err)
	}
	if !ok {
		if len(refs) == 0 {
			return none, nil
		}
		return none, &BrokenLink{
			File: headFile, Line: 1,
			Reason: BreakTruncated, Detail: "head is missing",
			Seq: refs[0].rec.Seq,
		}
	}
	if problem := c.problem(); problem != "" {
		return none, &BrokenLink{
			File: headFile, Line: 1, Seq: c.Seq,
			Reason: BreakEdited, Detail: problem,
		}
	}
	if len(refs) == 0 {
		return none, &BrokenLink{
			File: c.File, Line: 1, Seq: c.Seq,
			Reason: BreakTruncated,
			Detail: "head records a chain but the log is empty",
		}
	}
	last := refs[len(refs)-1]
	if c.Seq > last.rec.Seq {
		return none, &BrokenLink{
			Seq: last.rec.Seq + 1, File: c.File, Line: last.line + 1,
			Reason: BreakTruncated,
			Detail: "log ends before the committed head",
		}
	}
	if c.Seq < last.rec.Seq {
		for _, r := range refs {
			if r.rec.Seq == c.Seq+1 {
				return none, &BrokenLink{
					Seq: r.rec.Seq, File: r.file, Line: r.line,
					Reason: BreakExtended,
					Detail: "record is past the committed head",
				}
			}
		}
		return none, &BrokenLink{
			Seq: c.Seq + 1, File: last.file, Line: last.line,
			Reason: BreakExtended,
			Detail: "records are past the committed head",
		}
	}
	if c.Hash != last.rec.Hash || c.File != last.file {
		return none, &BrokenLink{
			Seq: last.rec.Seq, File: last.file, Line: last.line,
			Reason: BreakEdited,
			Detail: "committed head does not match the last record",
		}
	}
	info, err := os.Stat(filepath.Join(l.dir, c.File))
	if err != nil {
		return none, fmt.Errorf("audit: verify: stat %s: %w", c.File, err)
	}
	if info.Size() != c.Size {
		reason := BreakTruncated
		detail := "segment is shorter than the committed head"
		if info.Size() > c.Size {
			reason = BreakExtended
			detail = "segment is longer than the committed head"
		}
		return none, &BrokenLink{
			Seq: last.rec.Seq, File: c.File, Line: last.line,
			Reason: reason, Detail: detail,
		}
	}
	if s := c.Sealed; s != nil && refs[s.Seq-1].rec.Hash != s.Hash {
		return none, &BrokenLink{
			File: headFile, Line: 1, Seq: s.Seq,
			Reason: BreakEdited, Detail: "head's sealed record does not match the log",
		}
	}
	return c, nil
}

type ref struct {
	file   string
	line   int
	raw    []byte
	rec    stored
	reason BreakReason
	detail string
}

func collectRefs(segs []segment) []ref {
	refs := make([]ref, 0)
	for _, seg := range segs {
		switch {
		case seg.tooBig:
			refs = append(refs, ref{
				file: seg.name, line: 1,
				reason: BreakEdited,
				detail: "segment is larger than the read limit",
			})
			continue
		case seg.empty:
			refs = append(refs, ref{
				file: seg.name, line: 1,
				reason: BreakTruncated,
				detail: "empty segment",
			})
			continue
		}
		for i, line := range seg.lines {
			r := ref{file: seg.name, line: i + 1, raw: line}
			if seg.cut && i == len(seg.lines)-1 {
				r.reason = BreakTruncated
				r.detail = "record is cut off"
				refs = append(refs, r)
				continue
			}
			rec, detail, ok := parseRecord(line)
			if !ok {
				r.reason = BreakEdited
				r.detail = detail
				r.rec = rec
			} else {
				r.rec = rec
			}
			refs = append(refs, r)
		}
	}
	return refs
}

// linkageBreak classifies a record whose own hash is valid but which does
// not follow the previous record.
//
// A sequence number higher than expected is a removal when that expected
// number never appears later, and a reorder when it does (the missing
// record was moved, not dropped). A sequence that goes backwards is a
// reorder. A matching sequence whose prev points elsewhere is a removal
// when that hash is gone, and a reorder when the hash belongs to another
// record still in the log.
func linkageBreak(refs []ref, i int, expect uint64, prev string) *BrokenLink {
	r := refs[i]
	bl := &BrokenLink{Seq: r.rec.Seq, File: r.file, Line: r.line}
	if r.rec.Seq != expect {
		if r.rec.Seq < expect || seqLater(refs[i+1:], expect) {
			bl.Reason = BreakReordered
			bl.Detail = fmt.Sprintf("sequence is %d, expected %d", r.rec.Seq, expect)
			return bl
		}
		bl.Reason = BreakRemoved
		bl.Detail = fmt.Sprintf("sequence is %d, expected %d", r.rec.Seq, expect)
		return bl
	}
	if r.rec.Prev != prev && hashSeen(refs, r.rec.Prev) {
		bl.Reason = BreakReordered
		bl.Detail = "prev points at a different record"
		return bl
	}
	bl.Reason = BreakRemoved
	bl.Detail = "prev does not match the previous record"
	return bl
}

func seqLater(refs []ref, seq uint64) bool {
	for _, r := range refs {
		if r.reason == "" && r.rec.Seq == seq {
			return true
		}
	}
	return false
}

func hashSeen(refs []ref, hash string) bool {
	for _, r := range refs {
		if r.reason == "" && r.rec.Hash == hash {
			return true
		}
	}
	return false
}

// parseRecord checks that raw is the canonical encoding of one record and
// that its hash matches the body. On failure the reason is always edited;
// the caller reports truncation separately for a cut-off last line.
func parseRecord(raw []byte) (stored, string, bool) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return stored{}, "empty line", false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s stored
	if err := dec.Decode(&s); err != nil {
		return stored{}, "not a valid record", false
	}
	var trail json.RawMessage
	if err := dec.Decode(&trail); err != io.EOF {
		return stored{}, "trailing data after the record", false
	}
	if s.Fields == nil {
		return s, "fields must be an object", false
	}
	canon, err := marshalJSON(s)
	if err != nil {
		return s, "not a valid record", false
	}
	if !bytes.Equal(canon, raw) {
		return s, "record encoding was changed", false
	}
	if !isHexHash(s.Prev) || !isHexHash(s.Hash) {
		return s, "prev or hash is not 64 lowercase hex characters", false
	}
	sum, err := hashBody(s)
	if err != nil || sum != s.Hash {
		return s, "hash does not match the record", false
	}
	if _, err := entryFrom(s); err != nil {
		return s, "time is not RFC3339Nano", false
	}
	return s, "", true
}

type segment struct {
	name   string
	lines  [][]byte
	cut    bool
	empty  bool
	tooBig bool
}

func loadSegments(dir string) ([]segment, error) {
	names, err := segmentNames(dir)
	if err != nil {
		return nil, err
	}
	out := make([]segment, 0, len(names))
	for _, name := range names {
		seg, err := loadSegment(dir, name)
		if err != nil {
			return nil, err
		}
		out = append(out, seg)
	}
	return out, nil
}

func loadSegment(dir, name string) (segment, error) {
	path := filepath.Join(dir, name)
	info, err := os.Stat(path)
	if err != nil {
		return segment{}, fmt.Errorf("stat %s: %w", name, err)
	}
	if info.Size() > maxSegmentRead {
		return segment{name: name, tooBig: true}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return segment{}, fmt.Errorf("read %s: %w", name, err)
	}
	if len(data) == 0 {
		return segment{name: name, empty: true}, nil
	}
	cut := data[len(data)-1] != '\n'
	parts := bytes.Split(data, []byte("\n"))
	if !cut {
		parts = parts[:len(parts)-1]
	}
	return segment{name: name, lines: parts, cut: cut}, nil
}
