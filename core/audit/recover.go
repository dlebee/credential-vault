package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
)

// repairTail fixes the one crash window between a durable record and the
// head rename, and a torn last line.
//
// If the chain through the committed head is intact and a run of
// well-formed records follows it (one batch of Append), either as more
// bytes in the head's file or as the whole of the next segment, the head
// is moved forward past them.
//
// If the only extra bytes are a cut-off line at the end of the newest
// segment, and the bytes before that line match the head exactly, the
// partial line is truncated away. A partial line that is the whole of the
// next segment removes that file. Anything else is left for Verify.
//
// Every repair is written down: a [KindRepaired] record follows what was
// kept, and the head that covers it has no MAC of its own, so the next
// append made with the state key reports the kept records as written
// without it.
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
		if !torn {
			return nil
		}
		dropped, err := l.dropPartial(c, tail[0])
		if err != nil || dropped == 0 {
			return err
		}
		return l.markRepair(c, c, 0, dropped)
	}
	for _, r := range rest {
		if r.file != rest[0].file {
			return nil
		}
	}
	var dropped int64
	if torn {
		ok, err := l.cutTorn(rest[0].file, tail[0].raw)
		if err != nil || !ok {
			return err
		}
		dropped = int64(len(tail[0].raw))
	}
	tip, ok, err := l.adoptedTip(c, rest[:k])
	if err != nil || !ok {
		return err
	}
	return l.markRepair(c, tip, k, dropped)
}

// markRepair appends the record that says what a repair did after tip,
// the head the repair arrived at, and commits it. prior is the head that
// was on disk; the new head carries its MAC instead of one of its own.
func (l *Log) markRepair(prior, tip commit, adopted int, dropped int64) error {
	fields := map[string]string{}
	if adopted > 0 {
		fields["adopted"] = strconv.Itoa(adopted)
	}
	if dropped > 0 {
		fields["dropped_bytes"] = strconv.FormatInt(dropped, 10)
	}
	rec, line, err := encodeRecord(tip.Seq, tip.Hash, Entry{Vault: l.name(), Kind: KindRepaired, Fields: fields}, l.now().UTC())
	if err != nil {
		return err
	}
	if err := appendLine(filepath.Join(l.dir, tip.File), line); err != nil {
		return err
	}
	next := commit{Seq: rec.Seq, Hash: rec.Hash, File: tip.File, Size: tip.Size + int64(len(line)), Sealed: prior.Sealed}
	if prior.MAC != "" {
		next.Sealed = &sealed{Seq: prior.Seq, Hash: prior.Hash, MAC: prior.MAC, Prev: prior.Prev}
	}
	return writeCommit(l.dir, next)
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

// adoptedTip returns the head that covers good, the whole records just
// past c, when they are exactly what follows c in c's segment or fill the
// next segment.
func (l *Log) adoptedTip(c commit, good []ref) (commit, bool, error) {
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
			return commit{}, false, err
		}
		suffix, ok := suffixAfter(data, c)
		if !ok || !bytes.Equal(suffix, want) {
			return commit{}, false, nil
		}
		return commit{Seq: last.rec.Seq, Hash: last.rec.Hash, File: c.File, Size: int64(len(data))}, true, nil
	case next:
		head, err := os.ReadFile(filepath.Join(l.dir, c.File))
		if err != nil {
			return commit{}, false, err
		}
		suffix, ok := suffixAfter(head, c)
		if !ok || len(suffix) != 0 || int64(len(head)) != c.Size {
			return commit{}, false, nil
		}
		data, err := os.ReadFile(filepath.Join(l.dir, next))
		if err != nil {
			return commit{}, false, err
		}
		if !bytes.Equal(data, want) {
			return commit{}, false, nil
		}
		return commit{Seq: last.rec.Seq, Hash: last.rec.Hash, File: next, Size: int64(len(data))}, true, nil
	default:
		return commit{}, false, nil
	}
}

// dropPartial removes a torn tail that sits directly on the committed
// head, and returns how many bytes it removed.
func (l *Log) dropPartial(c commit, extra ref) (int64, error) {
	next, err := nextSegment(c.File)
	if err != nil {
		next = ""
	}
	switch extra.file {
	case c.File:
		path := filepath.Join(l.dir, c.File)
		data, err := os.ReadFile(path)
		if err != nil {
			return 0, err
		}
		suffix, ok := suffixAfter(data, c)
		if !ok || len(suffix) == 0 || bytes.Contains(suffix, []byte("\n")) || !bytes.Equal(suffix, extra.raw) {
			return 0, nil
		}
		return int64(len(suffix)), truncateFile(l.dir, path, c.Size)
	case next:
		headPath := filepath.Join(l.dir, c.File)
		head, err := os.ReadFile(headPath)
		if err != nil {
			return 0, err
		}
		suffix, ok := suffixAfter(head, c)
		if !ok || len(suffix) != 0 || int64(len(head)) != c.Size {
			return 0, nil
		}
		path := filepath.Join(l.dir, next)
		data, err := os.ReadFile(path)
		if err != nil {
			return 0, err
		}
		if len(data) == 0 || bytes.Contains(data, []byte("\n")) || !bytes.Equal(data, extra.raw) {
			return 0, nil
		}
		if err := os.Remove(path); err != nil {
			return 0, err
		}
		return int64(len(data)), syncDir(l.dir)
	default:
		return 0, nil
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
