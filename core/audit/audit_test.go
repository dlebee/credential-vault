package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testEpoch() time.Time {
	return time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)
}

type stubClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stubClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.t
	c.t = c.t.Add(time.Millisecond)
	return now
}

func openLog(t *testing.T, max int64) (string, *Log) {
	t.Helper()
	dir := t.TempDir()
	c := &stubClock{t: testEpoch()}
	opts := []Option{WithClock(c.Now)}
	if max > 0 {
		opts = append(opts, WithMaxBytes(max))
	}
	l, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return dir, l
}

func appendKind(t *testing.T, l *Log, kind string) Entry {
	t.Helper()
	e, err := l.Append(Entry{
		Vault:  "prod",
		Plugin: "vault",
		Kind:   kind,
		Fields: map[string]string{"via": "touch"},
	})
	if err != nil {
		t.Fatalf("append %s: %v", kind, err)
	}
	return e
}

func seed(t *testing.T) (string, *Log) {
	t.Helper()
	dir, l := openLog(t, 0)
	for _, kind := range []string{"create", "unlock", "lock"} {
		appendKind(t, l, kind)
	}
	return dir, l
}

func segmentFiles(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, ent := range ents {
		if strings.HasSuffix(ent.Name(), ".jsonl") {
			names = append(names, ent.Name())
		}
	}
	sort.Strings(names)
	return names
}

func allLines(t *testing.T, dir string) [][]byte {
	t.Helper()
	var lines [][]byte
	for _, name := range segmentFiles(t, dir) {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if len(b) == 0 || b[len(b)-1] != '\n' {
			t.Fatalf("%s does not end with a newline", name)
		}
		parts := bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
		lines = append(lines, parts...)
	}
	return lines
}

// contentHash is an independent check of the on-disk hash: SHA-256 of the
// canonical JSON object with the hash field removed.
func contentHash(t *testing.T, line []byte) (seq uint64, prev, sum string) {
	t.Helper()
	var rec struct {
		Seq    uint64            `json:"seq"`
		Time   string            `json:"time"`
		Vault  string            `json:"vault"`
		Plugin string            `json:"plugin"`
		Kind   string            `json:"kind"`
		Fields map[string]string `json:"fields"`
		Prev   string            `json:"prev"`
		Hash   string            `json:"hash"`
	}
	if err := json.Unmarshal(line, &rec); err != nil {
		t.Fatalf("line json: %v", err)
	}
	body := struct {
		Seq    uint64            `json:"seq"`
		Time   string            `json:"time"`
		Vault  string            `json:"vault"`
		Plugin string            `json:"plugin"`
		Kind   string            `json:"kind"`
		Fields map[string]string `json:"fields"`
		Prev   string            `json:"prev"`
	}{rec.Seq, rec.Time, rec.Vault, rec.Plugin, rec.Kind, rec.Fields, rec.Prev}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(body); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(bytes.TrimRight(buf.Bytes(), "\n"))
	got := hex.EncodeToString(digest[:])
	if got != rec.Hash {
		t.Fatalf("stored hash %s, content hash %s\n%s", rec.Hash, got, line)
	}
	return rec.Seq, rec.Prev, rec.Hash
}

func assertChain(t *testing.T, dir string) {
	t.Helper()
	lines := allLines(t, dir)
	prev := genesis
	for i, line := range lines {
		seq, gotPrev, hash := contentHash(t, line)
		if seq != uint64(i+1) {
			t.Fatalf("line %d seq %d", i+1, seq)
		}
		if gotPrev != prev {
			t.Fatalf("line %d prev %s, want %s", i+1, gotPrev, prev)
		}
		prev = hash
	}
}

func requireBreak(t *testing.T, err error, reason BreakReason, file string, line int, seq uint64) {
	t.Helper()
	var br *BrokenLink
	if !errors.As(err, &br) {
		t.Fatalf("got %v, want BrokenLink %s", err, reason)
	}
	if br.Reason != reason || br.File != file || br.Line != line || br.Seq != seq {
		t.Fatalf("break file=%s line=%d seq=%d reason=%s detail=%q, want %s %s:%d seq %d",
			br.File, br.Line, br.Seq, br.Reason, br.Detail, reason, file, line, seq)
	}
	if br.Detail == "" {
		t.Fatal("break has no detail")
	}
}

func writeRaw(t *testing.T, dir, name string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestChain(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		kinds []string
	}{
		{name: "empty", kinds: nil},
		{name: "one", kinds: []string{"create"}},
		{name: "three", kinds: []string{"create", "unlock", "lock"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir, l := openLog(t, 0)
			if err := l.Verify(); err != nil {
				t.Fatal(err)
			}
			for i, kind := range tt.kinds {
				e := appendKind(t, l, kind)
				wantTime := testEpoch().Add(time.Duration(i) * time.Millisecond)
				if !e.Time.Equal(wantTime) {
					t.Fatalf("time %s, want %s", e.Time, wantTime)
				}
				if e.Vault != "prod" || e.Kind != kind || e.Fields["via"] != "touch" {
					t.Fatalf("stamped entry %+v", e)
				}
				if e.Time.Location() != time.UTC {
					t.Fatalf("time location %s", e.Time.Location())
				}
			}
			if err := l.Verify(); err != nil {
				t.Fatal(err)
			}
			assertChain(t, dir)
			got, err := l.Query(Filter{}, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tt.kinds) {
				t.Fatalf("query %d, want %d", len(got), len(tt.kinds))
			}
			for i, e := range got {
				want := tt.kinds[len(tt.kinds)-1-i]
				if e.Kind != want {
					t.Fatalf("query[%d] kind %s, want %s", i, e.Kind, want)
				}
			}
		})
	}
}

func TestEditsDetected(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(t *testing.T, lines []string) []string
		line   int
		seq    uint64
	}{
		{
			name: "kind",
			mutate: func(t *testing.T, lines []string) []string {
				lines[1] = mustReplace(t, lines[1], `"kind":"unlock"`, `"kind":"lock"`)
				return lines
			},
			line: 2, seq: 2,
		},
		{
			name: "field",
			mutate: func(t *testing.T, lines []string) []string {
				lines[1] = mustReplace(t, lines[1], `"via":"touch"`, `"via":"mouse"`)
				return lines
			},
			line: 2, seq: 2,
		},
		{
			name: "hash",
			mutate: func(t *testing.T, lines []string) []string {
				lines[1] = flipHash(t, lines[1])
				return lines
			},
			line: 2, seq: 2,
		},
		{
			name: "whitespace",
			mutate: func(t *testing.T, lines []string) []string {
				lines[1] = mustReplace(t, lines[1], "{", "{ ")
				return lines
			},
			line: 2, seq: 2,
		},
		{
			name: "not json",
			mutate: func(t *testing.T, lines []string) []string {
				lines[1] = "not-json"
				return lines
			},
			line: 2, seq: 2,
		},
		{
			name: "first of two edits",
			mutate: func(t *testing.T, lines []string) []string {
				lines[0] = mustReplace(t, lines[0], `"kind":"create"`, `"kind":"nope"`)
				lines[2] = mustReplace(t, lines[2], `"kind":"lock"`, `"kind":"nope"`)
				return lines
			},
			line: 1, seq: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir, l := seed(t)
			name, lines := oneFile(t, dir)
			raw := strings.Join(tt.mutate(t, append([]string(nil), lines...)), "\n") + "\n"
			writeRaw(t, dir, name, []byte(raw))

			requireBreak(t, l.Verify(), BreakEdited, name, tt.line, tt.seq)

			l2, err := Open(dir, WithClock(time.Now))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := l2.Append(Entry{Kind: "after"}); err == nil {
				t.Fatal("append extended a broken log")
			} else {
				requireBreak(t, err, BreakEdited, name, tt.line, tt.seq)
			}
		})
	}
}

func TestRemovalAndReorder(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		mutate   func(lines []string) []string
		reason   BreakReason
		line     int
		seq      uint64
		sameSize bool
	}{
		{
			name: "delete middle",
			mutate: func(lines []string) []string {
				return []string{lines[0], lines[2]}
			},
			reason: BreakRemoved, line: 2, seq: 3,
		},
		{
			name: "delete first",
			mutate: func(lines []string) []string {
				return []string{lines[1], lines[2]}
			},
			reason: BreakRemoved, line: 1, seq: 2,
		},
		{
			name: "swap last two",
			mutate: func(lines []string) []string {
				return []string{lines[0], lines[2], lines[1]}
			},
			reason: BreakReordered, line: 2, seq: 3, sameSize: true,
		},
		{
			name: "reverse",
			mutate: func(lines []string) []string {
				return []string{lines[2], lines[1], lines[0]}
			},
			reason: BreakReordered, line: 1, seq: 3, sameSize: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir, l := seed(t)
			name, lines := oneFile(t, dir)
			body := strings.Join(tt.mutate(lines), "\n") + "\n"
			writeRaw(t, dir, name, []byte(body))
			requireBreak(t, l.Verify(), tt.reason, name, tt.line, tt.seq)

			_, err := l.Append(Entry{Kind: "after"})
			if tt.sameSize {
				// A reorder that keeps the file size and the head is not
				// visible to Append. The next Verify still reports it.
				if err != nil {
					t.Fatal(err)
				}
				requireBreak(t, l.Verify(), tt.reason, name, tt.line, tt.seq)
				return
			}
			if err == nil {
				t.Fatal("append ignored a size change")
			}
		})
	}
}

func TestTruncationDetected(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(t *testing.T, raw []byte) []byte
		file   string
		line   int
		seq    uint64
		query  bool
	}{
		{
			name: "chop last bytes",
			mutate: func(t *testing.T, raw []byte) []byte {
				if len(raw) < 5 {
					t.Fatal("line too short")
				}
				return raw[:len(raw)-5]
			},
			file: "000001.jsonl", line: 3, seq: 3, query: true,
		},
		{
			name: "strip trailing newline",
			mutate: func(t *testing.T, raw []byte) []byte {
				return bytes.TrimSuffix(raw, []byte("\n"))
			},
			file: "000001.jsonl", line: 3, seq: 3, query: true,
		},
		{
			name: "drop last record",
			mutate: func(t *testing.T, raw []byte) []byte {
				text := strings.TrimSuffix(string(raw), "\n")
				lines := strings.Split(text, "\n")
				return []byte(strings.Join(lines[:len(lines)-1], "\n") + "\n")
			},
			file: "000001.jsonl", line: 3, seq: 3,
		},
		{
			name: "empty the file",
			mutate: func(t *testing.T, raw []byte) []byte {
				return nil
			},
			file: "000001.jsonl", line: 1, seq: 1, query: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir, l := seed(t)
			name, _ := oneFile(t, dir)
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			writeRaw(t, dir, name, tt.mutate(t, raw))
			requireBreak(t, l.Verify(), BreakTruncated, tt.file, tt.line, tt.seq)
			if tt.query {
				if _, err := l.Query(Filter{}, 0); err == nil {
					t.Fatal("query accepted a cut-off log")
				}
			}
		})
	}

	t.Run("delete head", func(t *testing.T) {
		t.Parallel()
		dir, l := seed(t)
		if err := os.Remove(filepath.Join(dir, headFile)); err != nil {
			t.Fatal(err)
		}
		requireBreak(t, l.Verify(), BreakTruncated, headFile, 1, 1)
	})
}

func TestRotation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		max   int64
		n     int
		files int
	}{
		{name: "one file", max: 0, n: 4, files: 1},
		{name: "every record", max: 1, n: 4, files: 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir, l := openLog(t, tt.max)
			var kinds []string
			for i := 0; i < tt.n; i++ {
				kind := "k" + string(rune('a'+i))
				kinds = append(kinds, kind)
				if _, err := l.Append(Entry{
					Vault:  "prod",
					Plugin: "git",
					Kind:   kind,
					Fields: map[string]string{"n": kind},
				}); err != nil {
					t.Fatal(err)
				}
			}
			names := segmentFiles(t, dir)
			if len(names) != tt.files {
				t.Fatalf("files %v, want %d", names, tt.files)
			}
			for i, name := range names {
				want := "00000" + string(rune('1'+i)) + ".jsonl"
				if i < 9 && name != want {
					t.Fatalf("segment %s, want %s", name, want)
				}
			}
			if err := l.Verify(); err != nil {
				t.Fatal(err)
			}
			assertChain(t, dir)
			got, err := l.Query(Filter{}, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != tt.n {
				t.Fatalf("query %d", len(got))
			}
			for i, e := range got {
				want := kinds[len(kinds)-1-i]
				if e.Kind != want {
					t.Fatalf("query[%d] %s, want %s", i, e.Kind, want)
				}
			}
		})
	}

	t.Run("delete middle segment", func(t *testing.T) {
		t.Parallel()
		dir, l := openLog(t, 1)
		for _, kind := range []string{"a", "b", "c"} {
			if _, err := l.Append(Entry{Vault: "prod", Kind: kind}); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Remove(filepath.Join(dir, "000002.jsonl")); err != nil {
			t.Fatal(err)
		}
		requireBreak(t, l.Verify(), BreakRemoved, "000003.jsonl", 1, 3)
	})

	t.Run("edit earlier segment", func(t *testing.T) {
		t.Parallel()
		dir, l := openLog(t, 1)
		for _, kind := range []string{"a", "b", "c"} {
			if _, err := l.Append(Entry{Vault: "prod", Kind: kind}); err != nil {
				t.Fatal(err)
			}
		}
		path := filepath.Join(dir, "000001.jsonl")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		writeRaw(t, dir, "000001.jsonl", []byte(mustReplace(t, string(raw), `"kind":"a"`, `"kind":"z"`)))
		requireBreak(t, l.Verify(), BreakEdited, "000001.jsonl", 1, 1)
	})
}

func TestConcurrentAppends(t *testing.T) {
	t.Parallel()
	const goroutines = 8
	const per = 10
	dir, l := openLog(t, 1)

	var stop atomic.Bool
	var wg sync.WaitGroup
	var mu sync.Mutex
	var errs []error
	addErr := func(err error) {
		if err == nil {
			return
		}
		mu.Lock()
		errs = append(errs, err)
		mu.Unlock()
	}

	wg.Add(2)
	for range 2 {
		go func() {
			defer wg.Done()
			for !stop.Load() {
				if _, err := l.Query(Filter{}, 5); err != nil {
					addErr(err)
					return
				}
				if err := l.Verify(); err != nil {
					addErr(err)
					return
				}
			}
		}()
	}

	var appenders sync.WaitGroup
	for g := range goroutines {
		appenders.Add(1)
		go func(g int) {
			defer appenders.Done()
			for i := range per {
				_, err := l.Append(Entry{
					Vault:  "prod",
					Plugin: "git",
					Kind:   "push",
					Fields: map[string]string{"id": gAndI(g, i)},
				})
				addErr(err)
			}
		}(g)
	}
	appenders.Wait()
	stop.Store(true)
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(errs) > 0 {
		t.Fatalf("concurrent errors: %v", errs)
	}
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
	assertChain(t, dir)
	got, err := l.Query(Filter{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != goroutines*per {
		t.Fatalf("query %d, want %d", len(got), goroutines*per)
	}
	seen := map[string]bool{}
	for _, e := range got {
		id := e.Fields["id"]
		if seen[id] {
			t.Fatalf("duplicate id %s", id)
		}
		seen[id] = true
	}
	if len(seen) != goroutines*per {
		t.Fatalf("ids %d", len(seen))
	}
	if len(segmentFiles(t, dir)) < 2 {
		t.Fatal("expected rotation under concurrent appends")
	}
}

func TestQueryFilters(t *testing.T) {
	t.Parallel()
	dir, l := openLog(t, 0)
	inputs := []Entry{
		{Vault: "prod", Plugin: "git", Kind: "host.added", Fields: map[string]string{"host": "github.com"}},
		{Vault: "prod", Plugin: "git", Kind: "push", Fields: map[string]string{"repo": "cv"}},
		{Vault: "prod", Plugin: "azure", Kind: "login", Fields: map[string]string{"tenant": "contoso"}},
		{Vault: "prod", Plugin: "git", Kind: "push", Fields: map[string]string{"repo": "other", "note": "a&b <c>\nü"}},
	}
	got := make([]Entry, 0, len(inputs))
	for _, in := range inputs {
		e, err := l.Append(in)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, e)
	}
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
	assertChain(t, dir)

	beforeAll := got[0].Time.Add(-time.Nanosecond)
	tests := []struct {
		name  string
		f     Filter
		limit int
		want  []int
	}{
		{name: "all", f: Filter{}, limit: 0, want: []int{3, 2, 1, 0}},
		{name: "plugin git", f: Filter{Plugin: "git"}, limit: 0, want: []int{3, 1, 0}},
		{name: "kind push", f: Filter{Kind: "push"}, limit: 0, want: []int{3, 1}},
		{name: "plugin and kind", f: Filter{Plugin: "git", Kind: "push"}, limit: 0, want: []int{3, 1}},
		{name: "since", f: Filter{Since: got[2].Time}, limit: 0, want: []int{3, 2}},
		{name: "until", f: Filter{Until: got[1].Time}, limit: 0, want: []int{1, 0}},
		{name: "window", f: Filter{Since: got[1].Time, Until: got[2].Time}, limit: 0, want: []int{2, 1}},
		{name: "limit", f: Filter{}, limit: 2, want: []int{3, 2}},
		{name: "plugin limit", f: Filter{Plugin: "git"}, limit: 1, want: []int{3}},
		{name: "none", f: Filter{Plugin: "shell"}, limit: 0, want: nil},
		{name: "until before all", f: Filter{Until: beforeAll}, limit: 0, want: nil},
		{name: "since first", f: Filter{Since: got[0].Time}, limit: 0, want: []int{3, 2, 1, 0}},
		{name: "kind login", f: Filter{Kind: "login"}, limit: 0, want: []int{2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := l.Query(tt.f, tt.limit)
			if err != nil {
				t.Fatal(err)
			}
			if out == nil {
				t.Fatal("nil slice")
			}
			if len(out) != len(tt.want) {
				t.Fatalf("len %d, want %d", len(out), len(tt.want))
			}
			for i, idx := range tt.want {
				if out[i].Plugin != got[idx].Plugin || out[i].Kind != got[idx].Kind || !out[i].Time.Equal(got[idx].Time) {
					t.Fatalf("result[%d] %+v, want %+v", i, out[i], got[idx])
				}
				if len(out[i].Fields) != len(got[idx].Fields) {
					t.Fatalf("fields %+v, want %+v", out[i].Fields, got[idx].Fields)
				}
				for k, v := range got[idx].Fields {
					if out[i].Fields[k] != v {
						t.Fatalf("field %s %q, want %q", k, out[i].Fields[k], v)
					}
				}
			}
		})
	}
}

func TestAppendSkipsOldSegments(t *testing.T) {
	t.Parallel()
	dir, l := openLog(t, 0)
	const n = 20
	for i := range n {
		if _, err := l.Append(Entry{Vault: "v", Kind: "k", Fields: map[string]string{"i": fmt.Sprintf("%d", i)}}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	if l.file != "000001.jsonl" {
		t.Fatalf("segment %s, want one file so the later chmod is an earlier segment", l.file)
	}
	// The next record starts a new file. Append must not open 000001 after that.
	l.maxBytes = l.size
	if _, err := l.Append(Entry{Vault: "v", Kind: "rotate"}); err != nil {
		t.Fatal(err)
	}
	if l.file != "000002.jsonl" {
		t.Fatalf("segment %s", l.file)
	}
	old := filepath.Join(dir, "000001.jsonl")
	if err := os.Chmod(old, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(old, 0o600) })
	if _, err := l.Append(Entry{Vault: "v", Kind: "after"}); err != nil {
		t.Fatalf("append opened an earlier segment: %v", err)
	}
	if err := os.Chmod(old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
	assertChain(t, dir)
}

func TestCrashRecovery(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		max     int64
		setup   func(t *testing.T, dir string)
		recover bool
		reason  BreakReason
		file    string
		line    int
		seq     uint64
		records int
		// repaired is what the log.repaired record written by a
		// recovery says. It is the newest record after Open.
		repaired map[string]string
	}{
		{
			name:     "one record past head",
			setup:    func(t *testing.T, dir string) { restoreHeadAfter(t, dir, 0, 2, 1) },
			recover:  true,
			records:  4,
			repaired: map[string]string{"adopted": "1"},
		},
		{
			name:     "one record in the next segment",
			max:      1,
			setup:    func(t *testing.T, dir string) { restoreHeadAfter(t, dir, 1, 1, 1) },
			recover:  true,
			records:  3,
			repaired: map[string]string{"adopted": "1"},
		},
		{
			// One group-committed batch that crashed before the head was
			// written: every whole, chained record is kept.
			name:     "two records past head",
			setup:    func(t *testing.T, dir string) { restoreHeadAfter(t, dir, 0, 2, 2) },
			recover:  true,
			records:  5,
			repaired: map[string]string{"adopted": "2"},
		},
		{
			name: "bad hash past head",
			setup: func(t *testing.T, dir string) {
				restoreHeadAfter(t, dir, 0, 2, 1)
				name, lines := oneFile(t, dir)
				lines[len(lines)-1] = flipHash(t, lines[len(lines)-1])
				writeRaw(t, dir, name, []byte(strings.Join(lines, "\n")+"\n"))
			},
			reason:  BreakEdited,
			file:    "000001.jsonl",
			line:    3,
			seq:     3,
			records: 3,
		},
		{
			name: "partial line in the head file",
			setup: func(t *testing.T, dir string) {
				appendN(t, dir, 0, 2)
				raw, err := os.ReadFile(filepath.Join(dir, "000001.jsonl"))
				if err != nil {
					t.Fatal(err)
				}
				writeRaw(t, dir, "000001.jsonl", append(append([]byte{}, raw...), []byte(`{"torn`)...))
			},
			recover:  true,
			records:  3,
			repaired: map[string]string{"dropped_bytes": "6"},
		},
		{
			name: "partial line is the next segment",
			max:  1,
			setup: func(t *testing.T, dir string) {
				appendN(t, dir, 1, 1)
				writeRaw(t, dir, "000002.jsonl", []byte(`{"torn`))
			},
			recover:  true,
			records:  2,
			repaired: map[string]string{"dropped_bytes": "6"},
		},
		{
			name: "partial line after an extra record",
			setup: func(t *testing.T, dir string) {
				restoreHeadAfter(t, dir, 0, 2, 1)
				raw, err := os.ReadFile(filepath.Join(dir, "000001.jsonl"))
				if err != nil {
					t.Fatal(err)
				}
				writeRaw(t, dir, "000001.jsonl", append(append([]byte{}, raw...), []byte(`{"torn`)...))
			},
			recover:  true,
			records:  4,
			repaired: map[string]string{"adopted": "1", "dropped_bytes": "6"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			tt.setup(t, dir)
			l, err := Open(dir, WithClock((&stubClock{t: testEpoch()}).Now))
			if err != nil {
				t.Fatal(err)
			}
			err = l.Verify()
			if tt.recover {
				if err != nil {
					t.Fatal(err)
				}
				assertChain(t, dir)
				got, err := l.Query(Filter{}, 0)
				if err != nil {
					t.Fatal(err)
				}
				if len(got) != tt.records {
					t.Fatalf("records %d, want %d", len(got), tt.records)
				}
				if got[0].Kind != KindRepaired || !maps.Equal(got[0].Fields, tt.repaired) {
					t.Fatalf("newest record is %s %v, want %s %v", got[0].Kind, got[0].Fields, KindRepaired, tt.repaired)
				}
				if _, err := l.Append(Entry{Vault: "prod", Kind: "after"}); err != nil {
					t.Fatal(err)
				}
				if err := l.Verify(); err != nil {
					t.Fatal(err)
				}
				return
			}
			requireBreak(t, err, tt.reason, tt.file, tt.line, tt.seq)
			if _, err := l.Append(Entry{Kind: "after"}); err == nil {
				t.Fatal("append extended a broken log")
			}
		})
	}
}

// restoreHeadAfter writes keep records, saves head.json, writes more
// records, then puts the saved head back. max is passed to Open.
func restoreHeadAfter(t *testing.T, dir string, max int64, keep, more int) {
	t.Helper()
	l := appendN(t, dir, max, keep)
	head, err := os.ReadFile(filepath.Join(dir, headFile))
	if err != nil {
		t.Fatal(err)
	}
	for range more {
		if _, err := l.Append(Entry{Vault: "prod", Plugin: "vault", Kind: "extra", Fields: map[string]string{"via": "touch"}}); err != nil {
			t.Fatal(err)
		}
	}
	writeRaw(t, dir, headFile, head)
}

func appendN(t *testing.T, dir string, max int64, n int) *Log {
	t.Helper()
	c := &stubClock{t: testEpoch()}
	opts := []Option{WithClock(c.Now)}
	if max > 0 {
		opts = append(opts, WithMaxBytes(max))
	}
	l, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for range n {
		appendKind(t, l, "create")
	}
	return l
}

func TestExtendedPastHead(t *testing.T) {
	t.Parallel()
	dir, l := openLog(t, 0)
	appendKind(t, l, "create")
	appendKind(t, l, "unlock")
	head, err := os.ReadFile(filepath.Join(dir, headFile))
	if err != nil {
		t.Fatal(err)
	}
	appendKind(t, l, "lock")
	writeRaw(t, dir, headFile, head)
	requireBreak(t, l.Verify(), BreakExtended, "000001.jsonl", 3, 3)
	if _, err := l.Append(Entry{Kind: "after"}); err == nil {
		t.Fatal("append extended a log past a restored head")
	}
}

func TestCallerMutation(t *testing.T) {
	t.Parallel()
	_, l := openLog(t, 0)
	fields := map[string]string{"host": "github.com"}
	e, err := l.Append(Entry{Vault: "prod", Plugin: "git", Kind: "host.added", Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	fields["host"] = "evil.example"
	e.Fields["host"] = "also-evil"
	got, err := l.Query(Filter{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Fields["host"] != "github.com" {
		t.Fatalf("stored %q", got[0].Fields["host"])
	}
}

func TestReopenContinuesChain(t *testing.T) {
	t.Parallel()
	dir, l := openLog(t, 0)
	appendKind(t, l, "create")
	appendKind(t, l, "unlock")

	l2, err := Open(dir, WithClock((&stubClock{t: testEpoch().Add(time.Minute)}).Now))
	if err != nil {
		t.Fatal(err)
	}
	appendKind(t, l2, "lock")
	if err := l2.Verify(); err != nil {
		t.Fatal(err)
	}
	assertChain(t, dir)
	got, err := l2.Query(Filter{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Kind != "lock" || got[2].Kind != "create" {
		t.Fatalf("query %+v", kindsOf(got))
	}
	if _, err := l.Append(Entry{Kind: "stale"}); err == nil {
		t.Fatal("stale log appended after another Log wrote")
	}
}

func TestRecordTooLarge(t *testing.T) {
	t.Parallel()
	dir, l := openLog(t, 0)
	_, err := l.Append(Entry{Fields: map[string]string{"k": strings.Repeat("x", maxRecordBytes)}})
	if err == nil {
		t.Fatal("accepted an oversized record")
	}
	if !strings.Contains(err.Error(), "limit") {
		t.Fatalf("error %v", err)
	}
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
	if len(segmentFiles(t, dir)) != 0 {
		t.Fatal("oversized append wrote a segment")
	}
}

func TestBadInput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	filePath := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var nilLog *Log

	tests := []struct {
		name string
		fn   func() error
	}{
		{name: "empty dir", fn: func() error { _, err := Open(""); return err }},
		{name: "blank dir", fn: func() error { _, err := Open("  "); return err }},
		{name: "not a directory", fn: func() error { _, err := Open(filePath); return err }},
		{name: "nil option", fn: func() error { _, err := Open(t.TempDir(), nil); return err }},
		{name: "nil clock", fn: func() error { _, err := Open(t.TempDir(), WithClock(nil)); return err }},
		{name: "zero max", fn: func() error { _, err := Open(t.TempDir(), WithMaxBytes(0)); return err }},
		{name: "negative max", fn: func() error { _, err := Open(t.TempDir(), WithMaxBytes(-5)); return err }},
		{name: "max too large", fn: func() error {
			_, err := Open(t.TempDir(), WithMaxBytes(maxSegmentRead))
			return err
		}},
		{name: "nil append", fn: func() error { _, err := nilLog.Append(Entry{}); return err }},
		{name: "nil query", fn: func() error { _, err := nilLog.Query(Filter{}, 0); return err }},
		{name: "nil verify", fn: func() error { return nilLog.Verify() }},
		{name: "negative limit", fn: func() error {
			_, l := openLog(t, 0)
			_, err := l.Query(Filter{}, -1)
			return err
		}},
		{name: "invalid utf-8", fn: func() error {
			d, l := openLog(t, 0)
			_, err := l.Append(Entry{Fields: map[string]string{"k": string([]byte{0xff})}})
			if err == nil {
				return errors.New("accepted invalid UTF-8")
			}
			if vErr := l.Verify(); vErr != nil {
				return vErr
			}
			got, qErr := l.Query(Filter{}, 0)
			if qErr != nil {
				return qErr
			}
			if len(got) != 0 || len(segmentFiles(t, d)) != 0 {
				return errors.New("invalid append wrote a record")
			}
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.fn(); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestNilBrokenLink(t *testing.T) {
	t.Parallel()
	var b *BrokenLink
	if b.Error() == "" {
		t.Fatal("empty error")
	}
}

func oneFile(t *testing.T, dir string) (string, []string) {
	t.Helper()
	names := segmentFiles(t, dir)
	if len(names) != 1 {
		t.Fatalf("segments %v", names)
	}
	b, err := os.ReadFile(filepath.Join(dir, names[0]))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.TrimSuffix(string(b), "\n")
	return names[0], strings.Split(text, "\n")
}

func mustReplace(t *testing.T, s, old, new string) string {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("line has no %q\n%s", old, s)
	}
	return strings.Replace(s, old, new, 1)
}

func flipHash(t *testing.T, line string) string {
	t.Helper()
	const key = `"hash":"`
	i := strings.Index(line, key)
	if i < 0 {
		t.Fatalf("no hash in %s", line)
	}
	p := i + len(key)
	repl := byte('1')
	if line[p] == '1' {
		repl = '2'
	}
	return line[:p] + string(repl) + line[p+1:]
}

func gAndI(g, i int) string {
	return fmt.Sprintf("%d-%d", g, i)
}

func kindsOf(es []Entry) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.Kind
	}
	return out
}

// Appends that arrive together are group-committed: all of them land, in
// one chain, each with its own sequence number.
func TestAppendGroupCommitConcurrent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	const n = 300
	var wg sync.WaitGroup
	seqs := make(chan uint64, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := l.Append(Entry{Vault: "prod", Kind: "burst", Fields: map[string]string{"i": strconv.Itoa(i)}}); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	close(seqs)
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
	got, err := l.Query(Filter{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != n {
		t.Fatalf("%d records, want %d", len(got), n)
	}
	assertChain(t, dir)
}
