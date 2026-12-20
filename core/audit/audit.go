// Package audit is the append-only audit log for one vault.
//
// A log is a directory of JSON lines. Each line stores the SHA-256 of the
// previous record, so editing, removing, or reordering a line breaks the
// chain. [Log.Verify] reports the first broken link. [Log.Append] fsyncs
// every record. When a file reaches its size limit the next record starts
// a new file and the chain continues.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// DefaultMaxBytes is the rotation size used when [WithMaxBytes] is not set.
	DefaultMaxBytes int64 = 1 << 20

	// maxRecordBytes is the largest encoded record Append will write,
	// including its trailing newline. Larger input is rejected.
	maxRecordBytes = 1 << 20

	// maxSegmentRead is the largest segment Verify and Query will read.
	// A bigger file is reported as a broken link instead of being loaded.
	maxSegmentRead = 64 << 20

	genesis  = "0000000000000000000000000000000000000000000000000000000000000000"
	headFile = "head.json"
)

// BreakReason classifies the first chain failure reported by [Log.Verify].
type BreakReason string

const (
	// BreakEdited means the bytes of a record no longer match its hash,
	// or the bytes are not the canonical record encoding.
	BreakEdited BreakReason = "edited"
	// BreakRemoved means one or more records are missing before this point.
	BreakRemoved BreakReason = "removed"
	// BreakReordered means a record is present but is not the successor
	// the previous record points at.
	BreakReordered BreakReason = "reordered"
	// BreakTruncated means the log ends before the committed head, a
	// record is cut off mid-line, or the head file is missing.
	BreakTruncated BreakReason = "truncated"
	// BreakExtended means a well-formed record sits past the committed head.
	BreakExtended BreakReason = "extended"
)

// BrokenLink is the first record that does not follow the chain.
// Verify returns it as an error.
type BrokenLink struct {
	// Seq is the sequence number on the bad record, or the first missing
	// sequence when the tail of the log was cut.
	Seq uint64
	// File is the segment base name, or head.json when the tip file is the problem.
	File string
	// Line is the 1-based line inside File. It is the next line past the
	// end when a committed record is missing.
	Line int
	// Reason classifies the break.
	Reason BreakReason
	// Detail is a short explanation for logs. Tests and callers should use Reason.
	Detail string
}

// Error describes the broken link.
func (b *BrokenLink) Error() string {
	if b == nil {
		return "audit: broken link"
	}
	loc := b.File
	if b.Line > 0 && b.File != "" {
		loc = fmt.Sprintf("%s:%d", b.File, b.Line)
	}
	if loc == "" {
		loc = "log"
	}
	msg := string(b.Reason)
	if b.Detail != "" {
		msg = b.Detail
	}
	if b.Seq > 0 {
		return fmt.Sprintf("audit: %s: %s (seq %d)", loc, msg, b.Seq)
	}
	return fmt.Sprintf("audit: %s: %s", loc, msg)
}

// Entry is one audited event. Append stamps Time from the log clock
// and ignores any Time already set. Fields is copied; nil and empty
// are stored as an empty object.
type Entry struct {
	// Time is when the record was appended, in UTC.
	Time time.Time
	// Vault is the vault this event belongs to.
	Vault string
	// Plugin is the plugin that caused the event. It may be empty for
	// an event that belongs to the app rather than a plugin.
	Plugin string
	// Kind is the event name, such as "host.added" or "vault.unlock".
	Kind string
	// Fields is extra structured detail. Do not put secrets here.
	Fields map[string]string
}

// Filter selects entries for [Log.Query].
//
// An empty Plugin or Kind matches any value, so a zero Filter matches
// everything. Since and Until are inclusive; a zero time is unbounded.
// Matching uses the absolute instant, so a clock zone does not matter.
// Query cannot ask for only the entries whose plugin or kind is empty:
// an empty filter field is the wildcard.
type Filter struct {
	// Plugin, when non-empty, keeps only entries with this plugin name.
	Plugin string
	// Kind, when non-empty, keeps only entries with this kind.
	Kind string
	// Since, when non-zero, keeps entries at or after this instant.
	Since time.Time
	// Until, when non-zero, keeps entries at or before this instant.
	Until time.Time
}

func (f Filter) matches(e Entry) bool {
	if f.Plugin != "" && e.Plugin != f.Plugin {
		return false
	}
	if f.Kind != "" && e.Kind != f.Kind {
		return false
	}
	if !f.Since.IsZero() && e.Time.Before(f.Since) {
		return false
	}
	if !f.Until.IsZero() && e.Time.After(f.Until) {
		return false
	}
	return true
}

// Option configures a [Log] opened with [Open].
type Option func(*Log) error

// WithClock sets the clock used to stamp appended entries.
// now must not call back into the log. A nil clock is rejected.
func WithClock(now func() time.Time) Option {
	return func(l *Log) error {
		if now == nil {
			return errors.New("audit: nil clock")
		}
		l.clock = now
		return nil
	}
}

// WithMaxBytes sets the rotation threshold. The next record starts a new
// file when the current file is non-empty and adding the record would
// pass n. A single record larger than n is still written whole.
// n must be positive and small enough that a segment stays readable.
func WithMaxBytes(n int64) Option {
	return func(l *Log) error {
		if n <= 0 {
			return fmt.Errorf("audit: max bytes must be positive, got %d", n)
		}
		if n > maxSegmentRead-maxRecordBytes {
			return fmt.Errorf("audit: max bytes %d exceeds %d", n, maxSegmentRead-maxRecordBytes)
		}
		l.maxBytes = n
		return nil
	}
}

// Log is the audit log of one vault. Share one Log across goroutines.
// Do not copy a Log. Do not use two Logs on the same directory at once:
// a later Open sees what the first has committed, and Append on the
// first then refuses because its tip is stale.
type Log struct {
	mu       sync.RWMutex
	dir      string
	maxBytes int64
	clock    func() time.Time

	// broken is set when Open's full verification fails. Later Append
	// calls return it without writing. A cheap tip mismatch on Append
	// does not set it. Verify always re-reads the files.
	broken error

	seq  uint64
	hash string
	file string
	size int64
}

// Open opens the log in dir, creating the directory if needed.
// It verifies the chain once and remembers the tip. A crash that left
// exactly one well-formed record past the head, or a single cut-off
// line at the end of the newest segment, is repaired before that check.
// A log that still fails verification opens so Verify can report the
// break; Append returns that break and does not write.
func Open(dir string, opts ...Option) (*Log, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("audit: open: directory is empty")
	}
	l := &Log{
		dir:      dir,
		maxBytes: DefaultMaxBytes,
		clock:    time.Now,
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, errors.New("audit: open: nil option")
		}
		if err := opt(l); err != nil {
			return nil, err
		}
	}
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("audit: open: mkdir %s: %w", dir, err)
		}
	case err != nil:
		return nil, fmt.Errorf("audit: open: %s: %w", dir, err)
	case !info.IsDir():
		return nil, fmt.Errorf("audit: open: %s is not a directory", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("audit: open: chmod %s: %w", dir, err)
	}
	if err := l.load(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Log) load() error {
	if err := l.repairTail(); err != nil {
		return fmt.Errorf("audit: open: %w", err)
	}
	if err := l.verify(); err != nil {
		var br *BrokenLink
		if errors.As(err, &br) {
			l.broken = err
			return nil
		}
		return err
	}
	c, ok, err := readCommit(l.dir)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	l.seq = c.Seq
	l.hash = c.Hash
	l.file = c.File
	l.size = c.Size
	return nil
}

// Append writes e to the log and returns the stamped entry.
// Time on e is ignored; the log clock supplies it in UTC.
// Fields is copied. The record is fsynced before Append returns.
//
// Append does not re-read the log. It checks that head.json still matches
// the tip remembered at Open and that the current segment's size is
// unchanged, then writes. Call Verify to detect tampering.
func (l *Log) Append(e Entry) (Entry, error) {
	if l == nil {
		return Entry{}, errors.New("audit: append: nil log")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.broken != nil {
		return Entry{}, fmt.Errorf("audit: append: %w", l.broken)
	}
	if err := l.confirmTip(); err != nil {
		return Entry{}, err
	}

	now := l.now().UTC()
	prev := genesis
	if l.seq > 0 {
		prev = l.hash
	}
	rec := stored{
		Seq:    l.seq + 1,
		Time:   now.Format(time.RFC3339Nano),
		Vault:  e.Vault,
		Plugin: e.Plugin,
		Kind:   e.Kind,
		Fields: copyMap(e.Fields),
		Prev:   prev,
	}
	sum, err := hashBody(rec)
	if err != nil {
		return Entry{}, fmt.Errorf("audit: append: hash: %w", err)
	}
	rec.Hash = sum
	raw, err := marshalJSON(rec)
	if err != nil {
		return Entry{}, fmt.Errorf("audit: append: encode: %w", err)
	}
	line := append(raw, '\n')
	if len(line) > maxRecordBytes {
		return Entry{}, fmt.Errorf("audit: append: record is %d bytes, limit is %d", len(line), maxRecordBytes)
	}

	name, base := l.file, l.size
	if l.file == "" || (l.size > 0 && l.size+int64(len(line)) > l.maxBytes) {
		name, err = nextSegment(l.file)
		if err != nil {
			return Entry{}, err
		}
		base = 0
	}
	path := filepath.Join(l.dir, name)
	if err := appendLine(path, line); err != nil {
		return Entry{}, err
	}
	if base == 0 {
		if err := syncDir(l.dir); err != nil {
			return Entry{}, err
		}
	}
	newSize := base + int64(len(line))
	tip := commit{Seq: rec.Seq, Hash: rec.Hash, File: name, Size: newSize}
	if err := writeCommit(l.dir, tip); err != nil {
		return Entry{}, err
	}
	l.seq = tip.Seq
	l.hash = tip.Hash
	l.file = tip.File
	l.size = tip.Size

	e.Time = now
	e.Fields = copyMap(rec.Fields)
	return e, nil
}

// Query returns matching entries, newest appended first.
// limit 0 means no limit. A negative limit is an error.
//
// Query parses records. It does not check the hash chain; call Verify
// before trusting what it returns. A line that is not valid JSON,
// including a record cut off mid-line, returns an error and no entries.
func (l *Log) Query(f Filter, limit int) ([]Entry, error) {
	if l == nil {
		return nil, errors.New("audit: query: nil log")
	}
	if limit < 0 {
		return nil, fmt.Errorf("audit: query: limit %d is negative", limit)
	}
	l.mu.RLock()
	defer l.mu.RUnlock()

	segs, err := loadSegments(l.dir)
	if err != nil {
		return nil, fmt.Errorf("audit: query: %w", err)
	}
	out := []Entry{}
	for i := len(segs) - 1; i >= 0; i-- {
		seg := segs[i]
		if seg.empty {
			return nil, &BrokenLink{File: seg.name, Line: 1, Reason: BreakTruncated, Detail: "empty segment"}
		}
		if seg.tooBig {
			return nil, &BrokenLink{File: seg.name, Line: 1, Reason: BreakEdited, Detail: "segment is larger than the read limit"}
		}
		for j := len(seg.lines) - 1; j >= 0; j-- {
			lineNo := j + 1
			if seg.cut && j == len(seg.lines)-1 {
				return nil, &BrokenLink{
					File:   seg.name,
					Line:   lineNo,
					Reason: BreakTruncated,
					Detail: "record is cut off",
				}
			}
			e, err := parseEntry(seg.lines[j])
			if err != nil {
				return nil, fmt.Errorf("audit: query: %s:%d: %w", seg.name, lineNo, err)
			}
			if !f.matches(e) {
				continue
			}
			out = append(out, e)
			if limit > 0 && len(out) >= limit {
				return out, nil
			}
		}
	}
	return out, nil
}

func (l *Log) now() time.Time {
	if l.clock == nil {
		return time.Now()
	}
	return l.clock()
}

// confirmTip is the O(1) check Append makes before it writes. It reads
// head.json and stats the current segment. It does not open earlier segments.
func (l *Log) confirmTip() error {
	c, ok, err := readCommit(l.dir)
	if err != nil {
		return fmt.Errorf("audit: append: %w", err)
	}
	if l.seq == 0 {
		if ok {
			return errors.New("audit: append: committed head does not match this log")
		}
		return nil
	}
	if !ok || c.Seq != l.seq || c.Hash != l.hash || c.File != l.file || c.Size != l.size {
		return errors.New("audit: append: committed head does not match this log")
	}
	info, err := os.Stat(filepath.Join(l.dir, l.file))
	if err != nil {
		return fmt.Errorf("audit: append: stat %s: %w", l.file, err)
	}
	if info.Size() != l.size {
		return fmt.Errorf("audit: append: %s is %d bytes, committed %d", l.file, info.Size(), l.size)
	}
	return nil
}

func appendLine(path string, line []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("audit: append: open %s: %w", filepath.Base(path), err)
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return fmt.Errorf("audit: append: chmod %s: %w", filepath.Base(path), err)
	}
	if err := writeFull(f, line); err != nil {
		f.Close()
		return fmt.Errorf("audit: append: write %s: %w", filepath.Base(path), err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("audit: append: sync %s: %w", filepath.Base(path), err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("audit: append: close %s: %w", filepath.Base(path), err)
	}
	return nil
}

func writeFull(f *os.File, b []byte) error {
	for len(b) > 0 {
		n, err := f.Write(b)
		b = b[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("short write")
		}
	}
	return nil
}

type commit struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
	File string `json:"file"`
	Size int64  `json:"size"`
}

func (c commit) problem() string {
	if c.Seq == 0 {
		return "head seq is zero"
	}
	if !isHexHash(c.Hash) {
		return "head hash is invalid"
	}
	if !isSegmentName(c.File) {
		return "head file is invalid"
	}
	if c.Size <= 0 {
		return "head size is invalid"
	}
	return ""
}

func writeCommit(dir string, c commit) error {
	raw, err := marshalJSON(c)
	if err != nil {
		return fmt.Errorf("audit: head: encode: %w", err)
	}
	raw = append(raw, '\n')
	tmp := filepath.Join(dir, headFile+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("audit: head: open: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return fmt.Errorf("audit: head: chmod: %w", err)
	}
	if err := writeFull(f, raw); err != nil {
		f.Close()
		return fmt.Errorf("audit: head: write: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("audit: head: sync: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("audit: head: close: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, headFile)); err != nil {
		return fmt.Errorf("audit: head: replace: %w", err)
	}
	cleanup = false
	return syncDir(dir)
}

var errBadHead = errors.New("head is not valid JSON")

func readCommit(dir string) (commit, bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, headFile))
	if errors.Is(err, os.ErrNotExist) {
		return commit{}, false, nil
	}
	if err != nil {
		return commit{}, false, fmt.Errorf("read head: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c commit
	if err := dec.Decode(&c); err != nil {
		return commit{}, true, errBadHead
	}
	var trail json.RawMessage
	if err := dec.Decode(&trail); err != io.EOF {
		return commit{}, true, errBadHead
	}
	return c, true, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("audit: open dir %s: %w", dir, err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil && !ignorableDirSync(syncErr) {
		return fmt.Errorf("audit: sync dir %s: %w", dir, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("audit: close dir %s: %w", dir, closeErr)
	}
	return nil
}

func ignorableDirSync(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	return errno == syscall.EINVAL || errno == syscall.EPERM
}

func segmentNames(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	names := make([]string, 0, len(ents))
	for _, ent := range ents {
		if !isSegmentName(ent.Name()) {
			continue
		}
		if ent.IsDir() {
			return nil, fmt.Errorf("%s is a directory", ent.Name())
		}
		names = append(names, ent.Name())
	}
	sort.Strings(names)
	return names, nil
}

func nextSegment(current string) (string, error) {
	if current == "" {
		return "000001.jsonl", nil
	}
	base := strings.TrimSuffix(current, ".jsonl")
	n, err := strconv.Atoi(base)
	if err != nil || len(base) != 6 {
		return "", fmt.Errorf("audit: append: bad segment name %q", current)
	}
	if n >= 999999 {
		return "", errors.New("audit: append: segment number exhausted")
	}
	return fmt.Sprintf("%06d.jsonl", n+1), nil
}

func isSegmentName(name string) bool {
	base, ok := strings.CutSuffix(name, ".jsonl")
	if !ok || len(base) != 6 {
		return false
	}
	for _, c := range base {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isHexHash(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		default:
			return false
		}
	}
	return true
}

// stored is one JSON line. Hash is SHA-256 of the same object without Hash.
type stored struct {
	Seq    uint64            `json:"seq"`
	Time   string            `json:"time"`
	Vault  string            `json:"vault"`
	Plugin string            `json:"plugin"`
	Kind   string            `json:"kind"`
	Fields map[string]string `json:"fields"`
	Prev   string            `json:"prev"`
	Hash   string            `json:"hash"`
}

type body struct {
	Seq    uint64            `json:"seq"`
	Time   string            `json:"time"`
	Vault  string            `json:"vault"`
	Plugin string            `json:"plugin"`
	Kind   string            `json:"kind"`
	Fields map[string]string `json:"fields"`
	Prev   string            `json:"prev"`
}

func hashBody(s stored) (string, error) {
	raw, err := marshalJSON(body{
		Seq:    s.Seq,
		Time:   s.Time,
		Vault:  s.Vault,
		Plugin: s.Plugin,
		Kind:   s.Kind,
		Fields: s.Fields,
		Prev:   s.Prev,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return b, nil
}

func copyMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func entryFrom(s stored) (Entry, error) {
	t, err := time.Parse(time.RFC3339Nano, s.Time)
	if err != nil {
		return Entry{}, fmt.Errorf("time %q: %w", s.Time, err)
	}
	return Entry{
		Time:   t.UTC(),
		Vault:  s.Vault,
		Plugin: s.Plugin,
		Kind:   s.Kind,
		Fields: copyMap(s.Fields),
	}, nil
}

func parseEntry(raw []byte) (Entry, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return Entry{}, errors.New("empty line")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s stored
	if err := dec.Decode(&s); err != nil {
		return Entry{}, fmt.Errorf("invalid record: %w", err)
	}
	var trail json.RawMessage
	if err := dec.Decode(&trail); err != io.EOF {
		return Entry{}, errors.New("trailing data after the record")
	}
	return entryFrom(s)
}
