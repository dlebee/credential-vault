package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
)

// repairTail fixes the one crash window between a durable record and the
// head rename, and a torn last line.
//
// If the chain through the committed head is intact and exactly one
// well-formed record follows it, either as more bytes in the head's file
// or as the only line of the next segment, the head is moved forward to
// that record.
//
// If the only extra bytes are a cut-off line at the end of the newest
// segment, and the bytes before that line match the head exactly, the
// partial line is truncated away. A partial line that is the whole of the
// next segment removes that file. Anything else is left for Verify.
func (l *Log) repairTail() error {
	c, ok, err := readCommit(l.dir)
	if err != nil {
		if errors.Is(err, errBadHead) {
			return nil
		}
		return err
	}
	if !ok || c.problem() != "" {
		return nil
	}
	segs, err := loadSegments(l.dir)
	if err != nil {
		return err
	}
	refs := collectRefs(segs)
	prev := genesis
	var expect uint64 = 1
	n := 0
	for _, r := range refs {
		if uint64(n) == c.Seq {
			break
		}
		if r.reason != "" || r.rec.Seq != expect || r.rec.Prev != prev {
			break
		}
		prev = r.rec.Hash
		expect++
		n++
	}
	if n == 0 || uint64(n) != c.Seq || prev != c.Hash || refs[n-1].file != c.File {
		return nil
	}
	rest := refs[n:]
	// Past the head: a run of whole records chained from it (one batch of
	// Append, which never spans segments), then at most one cut-off line,
	// all in one segment.
	k := 0
	seq, hash := c.Seq, c.Hash
	for k < len(rest) && rest[k].reason == "" && rest[k].rec.Seq == seq+1 && rest[k].rec.Prev == hash {
		seq, hash = rest[k].rec.Seq, rest[k].rec.Hash
		k++
	}
	tail := rest[k:]
	torn := len(tail) == 1 && tail[0].reason == BreakTruncated && len(tail[0].raw) > 0
	if len(tail) > 1 || (len(tail) == 1 && !torn) {
		return nil
	}
	if k == 0 {
		if torn {
			return l.dropPartial(c, tail[0])
		}
		return nil
	}
	for _, r := range rest {
		if r.file != rest[0].file {
			return nil
		}
	}
	if torn {
		ok, err := l.cutTorn(rest[0].file, tail[0].raw)
		if err != nil || !ok {
			return err
		}
	}
	return l.rollHeadMany(c, rest[:k])
}

// cutTorn removes a cut-off last line raw from file when it follows a
// whole line.
func (l *Log) cutTorn(file string, raw []byte) (bool, error) {
	path := filepath.Join(l.dir, file)
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if bytes.Contains(raw, []byte("\n")) || len(data) <= len(raw) || !bytes.HasSuffix(data, raw) || data[len(data)-len(raw)-1] != '\n' {
		return false, nil
	}
	return true, truncateFile(l.dir, path, int64(len(data)-len(raw)))
}

// rollHeadMany commits good, the whole records just past c, when they
// are exactly what follows c in c's segment or fill the next segment.
func (l *Log) rollHeadMany(c commit, good []ref) error {
	var want []byte
	for _, r := range good {
		want = append(want, withNL(r.raw)...)
	}
	last := good[len(good)-1]
	next, err := nextSegment(c.File)
	if err != nil {
		next = ""
	}
	switch last.file {
	case c.File:
		data, err := os.ReadFile(filepath.Join(l.dir, c.File))
		if err != nil {
			return err
		}
		suffix, ok := suffixAfter(data, c)
		if !ok || !bytes.Equal(suffix, want) {
			return nil
		}
		return writeCommit(l.dir, commit{Seq: last.rec.Seq, Hash: last.rec.Hash, File: c.File, Size: int64(len(data))})
	case next:
		head, err := os.ReadFile(filepath.Join(l.dir, c.File))
		if err != nil {
			return err
		}
		suffix, ok := suffixAfter(head, c)
		if !ok || len(suffix) != 0 || int64(len(head)) != c.Size {
			return nil
		}
		data, err := os.ReadFile(filepath.Join(l.dir, next))
		if err != nil {
			return err
		}
		if !bytes.Equal(data, want) {
			return nil
		}
		return writeCommit(l.dir, commit{Seq: last.rec.Seq, Hash: last.rec.Hash, File: next, Size: int64(len(data))})
	default:
		return nil
	}
}

// dropPartial removes a torn tail that sits directly on the committed head.
func (l *Log) dropPartial(c commit, extra ref) error {
	next, err := nextSegment(c.File)
	if err != nil {
		next = ""
	}
	switch extra.file {
	case c.File:
		path := filepath.Join(l.dir, c.File)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		suffix, ok := suffixAfter(data, c)
		if !ok || len(suffix) == 0 || bytes.Contains(suffix, []byte("\n")) || !bytes.Equal(suffix, extra.raw) {
			return nil
		}
		return truncateFile(l.dir, path, c.Size)
	case next:
		headPath := filepath.Join(l.dir, c.File)
		head, err := os.ReadFile(headPath)
		if err != nil {
			return err
		}
		suffix, ok := suffixAfter(head, c)
		if !ok || len(suffix) != 0 || int64(len(head)) != c.Size {
			return nil
		}
		path := filepath.Join(l.dir, next)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(data) == 0 || bytes.Contains(data, []byte("\n")) || !bytes.Equal(data, extra.raw) {
			return nil
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		return syncDir(l.dir)
	default:
		return nil
	}
}

// suffixAfter returns the bytes after c.Size when that offset lands on the
// end of the committed tip record.
func suffixAfter(data []byte, c commit) ([]byte, bool) {
	if c.Size <= 0 || int64(len(data)) < c.Size {
		return nil, false
	}
	if data[c.Size-1] != '\n' {
		return nil, false
	}
	prefix := data[:c.Size]
	line := prefix[:len(prefix)-1]
	if i := bytes.LastIndexByte(line, '\n'); i >= 0 {
		line = line[i+1:]
	}
	rec, _, ok := parseRecord(line)
	if !ok || rec.Seq != c.Seq || rec.Hash != c.Hash {
		return nil, false
	}
	return data[c.Size:], true
}

func withNL(line []byte) []byte {
	out := make([]byte, len(line)+1)
	copy(out, line)
	out[len(line)] = '\n'
	return out
}

func truncateFile(dir, path string, size int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Truncate(size); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return syncDir(dir)
}
