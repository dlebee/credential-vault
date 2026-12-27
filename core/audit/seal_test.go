package audit

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/statemac"
)

func testKeys(t *testing.T) *statemac.Keyring {
	t.Helper()
	k := statemac.New()
	if err := k.SetMaster(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	return k
}

// openIn opens the log in dir with keys (nil for none).
func openIn(t *testing.T, dir string, keys *statemac.Keyring) *Log {
	t.Helper()
	l, err := Open(dir, WithClock((&stubClock{t: testEpoch()}).Now), WithKeys(keys))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func inspect(t *testing.T, l *Log) Report {
	t.Helper()
	rep, err := l.Inspect()
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	return rep
}

// newest returns the newest n entries, newest first.
func newest(t *testing.T, l *Log, n int) []Entry {
	t.Helper()
	got, err := l.Query(Filter{}, n)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != n {
		t.Fatalf("%d entries, want %d", len(got), n)
	}
	return got
}

func copyLog(t *testing.T, from, to string) {
	t.Helper()
	if err := os.MkdirAll(to, 0o700); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(from)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		raw, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		writeRaw(t, to, e.Name(), raw)
	}
}

func TestHeadMACCoversEveryKeyedAppend(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "prod")
	keys := testKeys(t)
	l := openIn(t, dir, keys)
	for range 3 {
		appendKind(t, l, "unlock")
	}
	if rep := inspect(t, l); rep != (Report{Records: 3, Authenticated: 3, HeadMAC: HeadMACValid, Anchor: AnchorValid, Sealed: 3}) {
		t.Fatalf("report %+v", rep)
	}
	// A later start checks the same head and adds nothing of its own.
	l = openIn(t, dir, keys)
	appendKind(t, l, "lock")
	if rep := inspect(t, l); rep != (Report{Records: 4, Authenticated: 4, HeadMAC: HeadMACValid, Anchor: AnchorValid, Sealed: 4}) {
		t.Fatalf("report after reopen %+v", rep)
	}
	// Without the key the MAC cannot be checked, and that is not an error.
	if rep := inspect(t, openIn(t, dir, statemac.New())); rep != (Report{Records: 4, HeadMAC: HeadMACUnchecked, Anchor: AnchorUnchecked}) {
		t.Fatalf("report without the key %+v", rep)
	}
}

func TestRewrittenLogIsDetectedWithKey(t *testing.T) {
	t.Parallel()
	keys := testKeys(t)
	// forged is a whole log with a correct chain, written without the key.
	forge := func(t *testing.T) string {
		dir := filepath.Join(t.TempDir(), "prod")
		l := openIn(t, dir, nil)
		for range 3 {
			appendKind(t, l, "forged")
		}
		return dir
	}
	seedKeyed := func(t *testing.T) (string, []byte) {
		dir := filepath.Join(t.TempDir(), "prod")
		l := openIn(t, dir, keys)
		for range 3 {
			appendKind(t, l, "unlock")
		}
		head, err := os.ReadFile(filepath.Join(dir, headFile))
		if err != nil {
			t.Fatal(err)
		}
		return dir, head
	}

	// The log was sealed, and then replaced by one with no MAC at all.
	// The anchor says it was sealed: this is refused, not noted.
	t.Run("head MAC removed", func(t *testing.T) {
		t.Parallel()
		dir, _ := seedKeyed(t)
		copyLog(t, forge(t), dir)
		l := openIn(t, dir, keys)
		rep, err := l.Inspect()
		requireBreak(t, err, BreakEdited, "prod.anchor.json", 1, 3)
		if rep != (Report{Records: 3, HeadMAC: HeadMACMissing, Anchor: AnchorValid, Sealed: 3}) {
			t.Fatalf("report %+v", rep)
		}
		requireBreak(t, l.Verify(), BreakEdited, "prod.anchor.json", 1, 3)
		if _, err := l.Append(Entry{Kind: "after"}); !errors.Is(err, ErrDamaged) {
			t.Fatalf("append sealed over a rewritten log: %v", err)
		}
		if err := l.Healthy(); !errors.Is(err, ErrDamaged) {
			t.Fatalf("healthy: %v", err)
		}
		if got := newest(t, l, 1); got[0].Kind != "forged" {
			t.Fatalf("something was written: %v", kindsOf(got))
		}
		// It stays refused after a restart.
		l = openIn(t, dir, keys)
		if _, err := l.Append(Entry{Kind: "after"}); !errors.Is(err, ErrDamaged) {
			t.Fatalf("append after a restart: %v", err)
		}
	})

	// The same with the anchor deleted too: nothing says the log was
	// ever sealed. It is taken as a log from before MACs, and the note
	// says that no anchor was there.
	t.Run("head MAC and anchor removed", func(t *testing.T) {
		t.Parallel()
		dir, _ := seedKeyed(t)
		copyLog(t, forge(t), dir)
		if err := os.Remove(dir + ".anchor.json"); err != nil {
			t.Fatal(err)
		}
		l := openIn(t, dir, keys)
		if rep := inspect(t, l); rep != (Report{Records: 3, HeadMAC: HeadMACMissing, Anchor: AnchorMissing}) {
			t.Fatalf("report %+v", rep)
		}
		appendKind(t, l, "after")
		got := newest(t, l, 2)
		want := map[string]string{"from": "1", "to": "3", "anchor": "missing"}
		if got[1].Kind != KindUnsealed || !maps.Equal(got[1].Fields, want) {
			t.Fatalf("entry before the append is %s %v, want %s %v", got[1].Kind, got[1].Fields, KindUnsealed, want)
		}
	})

	forgeUnderOldMAC := func(t *testing.T) string {
		dir, head := seedKeyed(t)
		var old commit
		mustDecode(t, head, &old)
		copyLog(t, forge(t), dir)
		raw, err := os.ReadFile(filepath.Join(dir, headFile))
		if err != nil {
			t.Fatal(err)
		}
		var c commit
		mustDecode(t, raw, &c)
		c.MAC, c.Prev = old.MAC, old.Prev
		enc, err := marshalJSON(c)
		if err != nil {
			t.Fatal(err)
		}
		writeRaw(t, dir, headFile, append(enc, '\n'))
		return dir
	}

	t.Run("head MAC kept", func(t *testing.T) {
		t.Parallel()
		dir := forgeUnderOldMAC(t)
		l := openIn(t, dir, keys)
		rep, err := l.Inspect()
		requireBreak(t, err, BreakEdited, headFile, 1, 3)
		if rep.HeadMAC != HeadMACMismatch || rep.Authenticated != 0 {
			t.Fatalf("report %+v", rep)
		}
		requireBreak(t, l.Verify(), BreakEdited, headFile, 1, 3)
		// The anchor shows the key is the right one and the log was
		// sealed: a MAC that does not match is not sealed over.
		if _, err := l.Append(Entry{Kind: "after"}); !errors.Is(err, ErrDamaged) {
			t.Fatalf("append sealed over a head whose MAC does not match: %v", err)
		}
		requireBreak(t, openIn(t, dir, keys).Verify(), BreakEdited, headFile, 1, 3)
	})

	t.Run("head MAC kept, anchor removed", func(t *testing.T) {
		t.Parallel()
		dir := forgeUnderOldMAC(t)
		if err := os.Remove(dir + ".anchor.json"); err != nil {
			t.Fatal(err)
		}
		l := openIn(t, dir, keys)
		requireBreak(t, l.Verify(), BreakEdited, headFile, 1, 3)
		// Without an anchor this is all that can be said (the key may
		// have changed): the log keeps recording, and says that nothing
		// before is covered.
		appendKind(t, l, "after")
		got := newest(t, l, 2)
		want := map[string]string{"from": "1", "to": "3", "head": "mismatch", "anchor": "missing"}
		if got[1].Kind != KindUnsealed || !maps.Equal(got[1].Fields, want) {
			t.Fatalf("entry before the append is %s %v, want %s %v", got[1].Kind, got[1].Fields, KindUnsealed, want)
		}
	})

	t.Run("sealed head kept over other records", func(t *testing.T) {
		t.Parallel()
		dir, head := seedKeyed(t)
		var old commit
		mustDecode(t, head, &old)
		// Four forged records under a head that claims the first three
		// are the ones the MAC covered.
		forged := forge(t)
		appendKind(t, openIn(t, forged, nil), "forged")
		copyLog(t, forged, dir)
		raw, err := os.ReadFile(filepath.Join(dir, headFile))
		if err != nil {
			t.Fatal(err)
		}
		var c commit
		mustDecode(t, raw, &c)
		c.Sealed = &sealed{Seq: old.Seq, Hash: old.Hash, MAC: old.MAC}
		enc, err := marshalJSON(c)
		if err != nil {
			t.Fatal(err)
		}
		writeRaw(t, dir, headFile, append(enc, '\n'))
		l := openIn(t, dir, keys)
		requireBreak(t, l.Verify(), BreakEdited, headFile, 1, 3)
		if _, err := l.Append(Entry{Kind: "after"}); err == nil {
			t.Fatal("append extended a log whose sealed head matches no record")
		}
	})

	t.Run("log moved from another vault", func(t *testing.T) {
		t.Parallel()
		dir, _ := seedKeyed(t)
		other := filepath.Join(t.TempDir(), "staging")
		copyLog(t, dir, other)
		rep, err := openIn(t, other, keys).Inspect()
		requireBreak(t, err, BreakEdited, headFile, 1, 3)
		if rep.HeadMAC != HeadMACMismatch {
			t.Fatalf("report %+v", rep)
		}
	})
}

func mustDecode(t *testing.T, raw []byte, c *commit) {
	t.Helper()
	dir := t.TempDir()
	writeRaw(t, dir, headFile, raw)
	got, ok, err := readCommit(dir)
	if err != nil || !ok {
		t.Fatalf("head: %v", err)
	}
	*c = got
}

func TestRecordsAddedPastSealedHeadAreFlagged(t *testing.T) {
	t.Parallel()
	keys := testKeys(t)
	dir := filepath.Join(t.TempDir(), "prod")
	l := openIn(t, dir, keys)
	appendKind(t, l, "create")
	appendKind(t, l, "unlock")
	head, err := os.ReadFile(filepath.Join(dir, headFile))
	if err != nil {
		t.Fatal(err)
	}
	// Another writer chains one record on and puts the MACed head back.
	appendKind(t, openIn(t, dir, nil), "forged")
	writeRaw(t, dir, headFile, head)

	l = openIn(t, dir, keys)
	got := newest(t, l, 2)
	if got[0].Kind != KindRepaired || got[0].Fields["adopted"] != "1" || got[1].Kind != "forged" {
		t.Fatalf("after open: %v", kindsOf(got))
	}
	if rep := inspect(t, l); rep != (Report{Records: 4, Authenticated: 2, HeadMAC: HeadMACMissing, Anchor: AnchorValid, Sealed: 2}) {
		t.Fatalf("report %+v", rep)
	}
	appendKind(t, l, "after")
	got = newest(t, l, 2)
	want := map[string]string{"from": "3", "to": "4"}
	if got[1].Kind != KindUnsealed || !maps.Equal(got[1].Fields, want) {
		t.Fatalf("entry before the append is %s %v, want %s %v", got[1].Kind, got[1].Fields, KindUnsealed, want)
	}
	if rep := inspect(t, l); rep != (Report{Records: 6, Authenticated: 6, HeadMAC: HeadMACValid, Anchor: AnchorValid, Sealed: 6}) {
		t.Fatalf("report after the keyed append %+v", rep)
	}
}

func TestAppendsWithoutKeyAreNamedOnceTheKeyArrives(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "prod")
	keys := statemac.New()
	l := openIn(t, dir, keys)
	appendKind(t, l, "create")
	appendKind(t, l, "denied")
	raw, err := os.ReadFile(filepath.Join(dir, headFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "mac") {
		t.Fatalf("head written without the key has a MAC: %s", raw)
	}
	if rep := inspect(t, l); rep != (Report{Records: 2, HeadMAC: HeadMACMissing, Anchor: AnchorMissing}) {
		t.Fatalf("report %+v", rep)
	}
	if err := keys.SetMaster(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	appendKind(t, l, "unlock")
	got := newest(t, l, 2)
	// The log was never sealed before: no anchor yet, and the note says so.
	want := map[string]string{"from": "1", "to": "2", "anchor": "missing"}
	if got[1].Kind != KindUnsealed || !maps.Equal(got[1].Fields, want) {
		t.Fatalf("entry before the append is %s %v, want %s %v", got[1].Kind, got[1].Fields, KindUnsealed, want)
	}
	if rep := inspect(t, l); rep != (Report{Records: 4, Authenticated: 4, HeadMAC: HeadMACValid, Anchor: AnchorValid, Sealed: 4}) {
		t.Fatalf("report %+v", rep)
	}

	// The key goes away (as after a restart): the head keeps the last
	// MACed one, and the next keyed append names only what came after it.
	locked := openIn(t, dir, statemac.New())
	appendKind(t, locked, "denied")
	if rep := inspect(t, openIn(t, dir, keys)); rep != (Report{Records: 5, Authenticated: 4, HeadMAC: HeadMACMissing, Anchor: AnchorValid, Sealed: 4}) {
		t.Fatalf("report after a locked append %+v", rep)
	}
	l = openIn(t, dir, keys)
	appendKind(t, l, "unlock")
	got = newest(t, l, 2)
	want = map[string]string{"from": "5", "to": "5"}
	if got[1].Kind != KindUnsealed || !maps.Equal(got[1].Fields, want) {
		t.Fatalf("entry before the append is %s %v, want %s %v", got[1].Kind, got[1].Fields, KindUnsealed, want)
	}
	// Nothing more to say on the next one.
	appendKind(t, l, "lock")
	if got := newest(t, l, 2); got[1].Kind != "unlock" {
		t.Fatalf("a second note was written: %v", kindsOf(got))
	}
}

func TestHeadWithoutMACFromOlderBuild(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "prod")
	old := openIn(t, dir, nil)
	appendKind(t, old, "create")
	appendKind(t, old, "unlock")
	before, err := os.ReadFile(filepath.Join(dir, headFile))
	if err != nil {
		t.Fatal(err)
	}
	if want := `"size":`; !strings.Contains(string(before), want) || strings.Contains(string(before), "mac") || strings.Contains(string(before), "sealed") {
		t.Fatalf("head without keys changed shape: %s", before)
	}

	keys := testKeys(t)
	l := openIn(t, dir, keys)
	if err := l.Verify(); err != nil {
		t.Fatalf("a head without a MAC fails verification: %v", err)
	}
	if rep := inspect(t, l); rep != (Report{Records: 2, HeadMAC: HeadMACMissing, Anchor: AnchorMissing}) {
		t.Fatalf("report %+v", rep)
	}
	appendKind(t, l, "lock")
	got := newest(t, l, 2)
	want := map[string]string{"from": "1", "to": "2", "anchor": "missing"}
	if got[1].Kind != KindUnsealed || got[1].Vault != "prod" || !maps.Equal(got[1].Fields, want) {
		t.Fatalf("entry before the append is %s %v, want %s %v", got[1].Kind, got[1].Fields, KindUnsealed, want)
	}
	if rep := inspect(t, openIn(t, dir, keys)); rep != (Report{Records: 4, Authenticated: 4, HeadMAC: HeadMACValid, Anchor: AnchorValid, Sealed: 4}) {
		t.Fatalf("report after migration %+v", rep)
	}
	assertChain(t, dir)
}

func TestAppendDropsStrayBytes(t *testing.T) {
	t.Parallel()
	dir, l := seed(t)
	path := filepath.Join(dir, "000001.jsonl")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("x"); err != nil {
		t.Fatal(err)
	}
	f.Close()

	appendKind(t, l, "after")
	if err := l.Healthy(); err != nil {
		t.Fatalf("healthy: %v", err)
	}
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
	assertChain(t, dir)
	got := newest(t, l, 2)
	want := map[string]string{"dropped_bytes": "1"}
	if got[0].Kind != "after" || got[1].Kind != KindRepaired || !maps.Equal(got[1].Fields, want) {
		t.Fatalf("got %s then %s %v", got[0].Kind, got[1].Kind, got[1].Fields)
	}
}

func TestAppendRefusesWholeLinesPastHead(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		extra string
	}{
		{name: "a line that is not a record", extra: "x\n"},
		{name: "a line then a cut-off one", extra: "{}\n{"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir, l := seed(t)
			if err := l.Healthy(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "000001.jsonl")
			good, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			writeRaw(t, dir, "000001.jsonl", append(append([]byte{}, good...), tt.extra...))
			if _, err := l.Append(Entry{Kind: "after"}); err == nil {
				t.Fatal("append wrote after lines it did not write")
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasSuffix(after, []byte(tt.extra)) {
				t.Fatal("the added lines were removed")
			}
			first := l.Healthy()
			if first == nil {
				t.Fatal("healthy after a refused append")
			}
			// The state stays, even once the file looks right again.
			writeRaw(t, dir, "000001.jsonl", good)
			if _, err := l.Append(Entry{Kind: "after"}); err == nil {
				t.Fatal("append went on after a failure")
			}
			if got := l.Healthy(); got == nil || got.Error() != first.Error() {
				t.Fatalf("healthy changed to %v", got)
			}
			// A new start reads the files again.
			l2, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := l2.Healthy(); err != nil {
				t.Fatalf("healthy after reopen: %v", err)
			}
		})
	}
}

func TestHealthyReportsBrokenChain(t *testing.T) {
	t.Parallel()
	dir, _ := seed(t)
	name, lines := oneFile(t, dir)
	lines[1] = flipHash(t, lines[1])
	writeRaw(t, dir, name, []byte(strings.Join(lines, "\n")+"\n"))
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if l.Healthy() == nil {
		t.Fatal("a log opened with a broken chain is healthy")
	}
}
