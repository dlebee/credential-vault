package audit

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/statemac"
)

// snapshot is every file of a log, and its anchor, at one moment.
type snapshot struct {
	files  map[string][]byte
	anchor []byte
}

func snap(t *testing.T, dir string) snapshot {
	t.Helper()
	s := snapshot{files: map[string][]byte{}}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		s.files[e.Name()] = raw
	}
	s.anchor, _ = os.ReadFile(dir + ".anchor.json")
	return s
}

// putLog puts a snapshot's log files back, and nothing else.
func (s snapshot) putLog(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if !e.IsDir() {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, raw := range s.files {
		writeRaw(t, dir, name, raw)
	}
}

func (s snapshot) putAnchor(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(dir+".anchor.json", s.anchor, 0o600); err != nil {
		t.Fatal(err)
	}
}

func sealedLog(t *testing.T, keys *statemac.Keyring, n int) (string, *Log) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "prod")
	l := openIn(t, dir, keys)
	for range n {
		appendKind(t, l, "unlock")
	}
	return dir, l
}

// A program that kept an early MACed head puts it back over the first
// records, adds records of its own on top and lets the app seal them at
// the next approval. The anchor says the log was sealed further than
// that head: nothing is sealed over.
func TestEarlierSealedHeadUnderOtherRecordsIsRefused(t *testing.T) {
	t.Parallel()
	keys := testKeys(t)
	dir, l := sealedLog(t, keys, 2)
	early := snap(t, dir)
	for range 4 {
		appendKind(t, l, "secret.read")
	}

	early.putLog(t, dir)
	other := openIn(t, dir, nil)
	for range 3 {
		appendKind(t, other, "forged")
	}

	l = openIn(t, dir, keys)
	rep, err := l.Inspect()
	requireBreak(t, err, BreakRemoved, "prod.anchor.json", 1, 6)
	if rep.Authenticated != 2 || rep.Sealed != 6 || rep.Records != 5 {
		t.Fatalf("report %+v", rep)
	}
	if _, err := l.Append(Entry{Kind: "after"}); !errors.Is(err, ErrDamaged) {
		t.Fatalf("the forged records were sealed: %v", err)
	}
	if got := newest(t, l, 1); got[0].Kind != "forged" {
		t.Fatalf("something was written: %v", kindsOf(got))
	}
}

// With the anchor out of the way the app seals over a log that was cut
// back (and says so in the log). Putting the anchor back afterwards does
// not make that log pass: the record at the anchor's place is not the
// one that was sealed.
func TestAnchorPutBackOverAnotherHistoryIsRefused(t *testing.T) {
	t.Parallel()
	keys := testKeys(t)
	dir, l := sealedLog(t, keys, 2)
	early := snap(t, dir)
	for range 4 {
		appendKind(t, l, "secret.read")
	}
	late := snap(t, dir)

	early.putLog(t, dir)
	if err := os.Remove(dir + ".anchor.json"); err != nil {
		t.Fatal(err)
	}
	l = openIn(t, dir, keys)
	for range 5 {
		appendKind(t, l, "other")
	}
	if rep := inspect(t, l); rep.Records != 8 || rep.Authenticated != 8 {
		t.Fatalf("report %+v", rep)
	}
	late.putAnchor(t, dir)
	l = openIn(t, dir, keys)
	rep, err := l.Inspect()
	requireBreak(t, err, BreakEdited, "prod.anchor.json", 1, 6)
	if rep.Sealed != 6 {
		t.Fatalf("report %+v", rep)
	}
}

// What stays open, said in the package documentation: the whole earlier
// set (log, head and anchor as they were together) put back is a log the
// app really wrote. This test is here so that the claim stays honest.
func TestWholeEarlierSetPutBackIsNotSeen(t *testing.T) {
	t.Parallel()
	keys := testKeys(t)
	dir, l := sealedLog(t, keys, 2)
	early := snap(t, dir)
	for range 4 {
		appendKind(t, l, "secret.read")
	}
	early.putLog(t, dir)
	early.putAnchor(t, dir)
	l = openIn(t, dir, keys)
	if rep := inspect(t, l); rep != (Report{Records: 2, Authenticated: 2, HeadMAC: HeadMACValid, Anchor: AnchorValid, Sealed: 2}) {
		t.Fatalf("report %+v", rep)
	}
	appendKind(t, l, "after")
}

// A log that was sealed and is now empty, or gone, was wiped. It does not
// start again at 1 as if nothing had been there.
func TestWipedLogIsRefused(t *testing.T) {
	t.Parallel()
	keys := testKeys(t)

	t.Run("files deleted", func(t *testing.T) {
		t.Parallel()
		dir, _ := sealedLog(t, keys, 3)
		snapshot{}.putLog(t, dir)
		l := openIn(t, dir, keys)
		rep, err := l.Inspect()
		requireBreak(t, err, BreakRemoved, "prod.anchor.json", 1, 3)
		if rep.Records != 0 || rep.Sealed != 3 {
			t.Fatalf("report %+v", rep)
		}
		if _, err := l.Append(Entry{Kind: "create"}); !errors.Is(err, ErrDamaged) {
			t.Fatalf("a wiped log started again: %v", err)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Fatalf("files were written: %v", left)
		}
	})

	t.Run("folder deleted", func(t *testing.T) {
		t.Parallel()
		dir, _ := sealedLog(t, keys, 3)
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		l := openIn(t, dir, keys)
		requireBreak(t, l.Verify(), BreakRemoved, "prod.anchor.json", 1, 3)
		if _, err := l.Append(Entry{Kind: "create"}); !errors.Is(err, ErrDamaged) {
			t.Fatalf("a wiped log started again: %v", err)
		}
	})

	// Wiped while the app was not running; the app then writes a few
	// entries before the first approval. Those have no MAC to carry.
	t.Run("restarted at 1 before the key was there", func(t *testing.T) {
		t.Parallel()
		dir, _ := sealedLog(t, keys, 3)
		snapshot{}.putLog(t, dir)
		late := statemac.New()
		l := openIn(t, dir, late)
		appendKind(t, l, "denied")
		appendKind(t, l, "denied")
		if err := late.SetMaster(bytes.Repeat([]byte{7}, 32)); err != nil {
			t.Fatal(err)
		}
		if _, err := l.Append(Entry{Kind: "unlock"}); !errors.Is(err, ErrDamaged) {
			t.Fatalf("a log that restarted at 1 was sealed: %v", err)
		}
		requireBreak(t, l.Verify(), BreakEdited, "prod.anchor.json", 1, 3)
		if err := l.Healthy(); !errors.Is(err, ErrDamaged) {
			t.Fatalf("healthy: %v", err)
		}
	})
}

// The MAC of a head covers which head was sealed before it, and an
// anchor's MAC is its own: neither can be used as the other, and a head
// cannot be given another place in the order of seals.
func TestSealsAreBoundToTheirPlace(t *testing.T) {
	t.Parallel()
	keys := testKeys(t)
	dir, _ := sealedLog(t, keys, 3)
	raw, err := os.ReadFile(filepath.Join(dir, headFile))
	if err != nil {
		t.Fatal(err)
	}
	var c commit
	mustDecode(t, raw, &c)
	if c.MAC == "" || c.Prev == nil || *c.Prev != 2 {
		t.Fatalf("head %s", raw)
	}

	// The same head said to follow another seal.
	other := c
	one := uint64(1)
	other.Prev = &one
	enc, _ := marshalJSON(other)
	writeRaw(t, dir, headFile, append(enc, '\n'))
	requireBreak(t, openIn(t, dir, keys).Verify(), BreakEdited, headFile, 1, 3)
	// The same head with what it follows left out, as heads were before.
	other.Prev = nil
	enc, _ = marshalJSON(other)
	writeRaw(t, dir, headFile, append(enc, '\n'))
	requireBreak(t, openIn(t, dir, keys).Verify(), BreakEdited, headFile, 1, 3)
	writeRaw(t, dir, headFile, raw)

	// A head's MAC written into an anchor.
	good, err := os.ReadFile(dir + ".anchor.json")
	if err != nil {
		t.Fatal(err)
	}
	enc, _ = marshalJSON(anchor{Seq: c.Seq, Hash: c.Hash, MAC: c.MAC})
	if err := os.WriteFile(dir+".anchor.json", enc, 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := inspect(t, openIn(t, dir, keys)); rep.Anchor != AnchorMismatch {
		t.Fatalf("a head's MAC passed as an anchor: %+v", rep)
	}
	// An anchor moved to another vault's log.
	elsewhere := filepath.Join(t.TempDir(), "staging")
	copyLog(t, dir, elsewhere)
	if err := os.WriteFile(elsewhere+".anchor.json", good, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, _ := openIn(t, elsewhere, keys).Inspect()
	if rep.Anchor != AnchorMismatch {
		t.Fatalf("another log's anchor passed: %+v", rep)
	}
}

// The anchor is written after the head. A crash in between leaves an
// anchor one seal behind, which is not a reason to refuse.
func TestAnchorBehindItsHeadIsAccepted(t *testing.T) {
	t.Parallel()
	keys := testKeys(t)
	dir, l := sealedLog(t, keys, 2)
	early := snap(t, dir)
	appendKind(t, l, "unlock")
	appendKind(t, l, "lock")
	early.putAnchor(t, dir)

	l = openIn(t, dir, keys)
	if rep := inspect(t, l); rep != (Report{Records: 4, Authenticated: 4, HeadMAC: HeadMACValid, Anchor: AnchorValid, Sealed: 2}) {
		t.Fatalf("report %+v", rep)
	}
	appendKind(t, l, "after")
	if got := newest(t, l, 2); got[1].Kind != "lock" {
		t.Fatalf("a note was written: %v", kindsOf(got))
	}
	if rep := inspect(t, l); rep.Sealed != 5 {
		t.Fatalf("the anchor did not catch up: %+v", rep)
	}
}

// An anchor that is gone is said, where the log shows one was written.
func TestMissingAnchorIsNamed(t *testing.T) {
	t.Parallel()
	keys := testKeys(t)
	dir, _ := sealedLog(t, keys, 3)
	if err := os.Remove(dir + ".anchor.json"); err != nil {
		t.Fatal(err)
	}
	l := openIn(t, dir, keys)
	if rep := inspect(t, l); rep != (Report{Records: 3, Authenticated: 3, HeadMAC: HeadMACValid, Anchor: AnchorMissing}) {
		t.Fatalf("report %+v", rep)
	}
	appendKind(t, l, "after")
	got := newest(t, l, 2)
	if got[1].Kind != KindUnsealed || !maps.Equal(got[1].Fields, map[string]string{"anchor": "missing"}) {
		t.Fatalf("entry before the append is %s %v", got[1].Kind, got[1].Fields)
	}
	// It is written again, and said once.
	if rep := inspect(t, l); rep.Anchor != AnchorValid || rep.Sealed != 5 {
		t.Fatalf("report %+v", rep)
	}
	appendKind(t, l, "again")
	if got := newest(t, l, 2); got[1].Kind != "after" {
		t.Fatalf("a second note: %v", kindsOf(got))
	}
}

// With another state key (every vault destroyed and the app set up
// again) neither the head nor the anchor checks out. That is not held
// against the log as a wipe would be: it says so and goes on.
func TestAnotherKeyIsNotedNotRefused(t *testing.T) {
	t.Parallel()
	dir, _ := sealedLog(t, testKeys(t), 3)
	next := statemac.New()
	if err := next.SetMaster(bytes.Repeat([]byte{9}, 32)); err != nil {
		t.Fatal(err)
	}
	l := openIn(t, dir, next)
	rep, err := l.Inspect()
	requireBreak(t, err, BreakEdited, headFile, 1, 3)
	if rep.Anchor != AnchorMismatch {
		t.Fatalf("report %+v", rep)
	}
	appendKind(t, l, "after")
	got := newest(t, l, 2)
	want := map[string]string{"from": "1", "to": "3", "head": "mismatch", "anchor": "mismatch"}
	if got[1].Kind != KindUnsealed || !maps.Equal(got[1].Fields, want) {
		t.Fatalf("entry before the append is %s %v", got[1].Kind, got[1].Fields)
	}
	if rep := inspect(t, l); rep != (Report{Records: 5, Authenticated: 5, HeadMAC: HeadMACValid, Anchor: AnchorValid, Sealed: 5}) {
		t.Fatalf("report %+v", rep)
	}
}

// v1Head rewrites the head of a sealed log the way the build before
// anchors wrote it: a MAC over the name, the sequence number and the
// hash, and no anchor beside the log.
func v1Head(t *testing.T, dir string, keys *statemac.Keyring) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, headFile))
	if err != nil {
		t.Fatal(err)
	}
	var c commit
	mustDecode(t, raw, &c)
	l := &Log{dir: dir, keys: keys}
	mac, err := keys.Sum(l.headLabel(), headData(c.Seq, c.Hash, nil))
	if err != nil {
		t.Fatal(err)
	}
	c.MAC, c.Prev = mac, nil
	enc, err := marshalJSON(c)
	if err != nil {
		t.Fatal(err)
	}
	writeRaw(t, dir, headFile, append(enc, '\n'))
	if err := os.Remove(dir + ".anchor.json"); err != nil {
		t.Fatal(err)
	}
}

// A log sealed by the build before anchors existed is taken as it is: its
// MAC still checks, nothing is noted, and from the next seal it has an
// anchor and the bound MAC.
func TestLogSealedBeforeAnchorsUpgradesInPlace(t *testing.T) {
	t.Parallel()
	keys := testKeys(t)

	t.Run("sealed head", func(t *testing.T) {
		t.Parallel()
		dir, _ := sealedLog(t, keys, 3)
		v1Head(t, dir, keys)
		l := openIn(t, dir, keys)
		if rep := inspect(t, l); rep != (Report{Records: 3, Authenticated: 3, HeadMAC: HeadMACValid, Anchor: AnchorMissing}) {
			t.Fatalf("report %+v", rep)
		}
		appendKind(t, l, "after")
		if got := newest(t, l, 2); got[1].Kind != "unlock" {
			t.Fatalf("a note was written: %v", kindsOf(got))
		}
		if rep := inspect(t, openIn(t, dir, keys)); rep != (Report{Records: 4, Authenticated: 4, HeadMAC: HeadMACValid, Anchor: AnchorValid, Sealed: 4}) {
			t.Fatalf("report after the upgrade %+v", rep)
		}
		raw, _ := os.ReadFile(filepath.Join(dir, headFile))
		if !strings.Contains(string(raw), `"prev":3`) {
			t.Fatalf("head %s", raw)
		}
		assertChain(t, dir)
	})

	t.Run("sealed head and records since", func(t *testing.T) {
		t.Parallel()
		dir, _ := sealedLog(t, keys, 3)
		v1Head(t, dir, keys)
		appendKind(t, openIn(t, dir, statemac.New()), "denied")
		raw, _ := os.ReadFile(filepath.Join(dir, headFile))
		if !strings.Contains(string(raw), `"sealed":{"seq":3,`) || strings.Contains(string(raw), "prev") {
			t.Fatalf("head %s", raw)
		}
		l := openIn(t, dir, keys)
		if rep := inspect(t, l); rep != (Report{Records: 4, Authenticated: 3, HeadMAC: HeadMACMissing, Anchor: AnchorMissing}) {
			t.Fatalf("report %+v", rep)
		}
		appendKind(t, l, "after")
		got := newest(t, l, 2)
		want := map[string]string{"from": "4", "to": "4", "anchor": "missing"}
		if got[1].Kind != KindUnsealed || !maps.Equal(got[1].Fields, want) {
			t.Fatalf("entry before the append is %s %v", got[1].Kind, got[1].Fields)
		}
		if rep := inspect(t, l); rep != (Report{Records: 6, Authenticated: 6, HeadMAC: HeadMACValid, Anchor: AnchorValid, Sealed: 6}) {
			t.Fatalf("report %+v", rep)
		}
	})
}

// A log that takes no entries is set aside whole, and the new one starts
// by saying what it replaces.
func TestStartOver(t *testing.T) {
	t.Parallel()
	keys := testKeys(t)

	t.Run("a line of rubbish in the log", func(t *testing.T) {
		t.Parallel()
		dir, l := sealedLog(t, keys, 3)
		before := snap(t, dir)
		if _, err := l.StartOver(); !errors.Is(err, ErrNotDamaged) {
			t.Fatalf("a good log was set aside: %v", err)
		}
		f, err := os.OpenFile(filepath.Join(dir, "000001.jsonl"), os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString("rubbish\n")
		f.Close()

		l = openIn(t, dir, keys)
		if err := l.Healthy(); !errors.Is(err, ErrDamaged) {
			t.Fatalf("healthy: %v", err)
		}
		if _, err := l.Append(Entry{Kind: "secret.read"}); !errors.Is(err, ErrDamaged) {
			t.Fatalf("append: %v", err)
		}
		// Not without the key: the first entry would have no MAC.
		if _, err := openIn(t, dir, statemac.New()).StartOver(); !errors.Is(err, statemac.ErrNoKey) {
			t.Fatalf("start over without the key: %v", err)
		}

		archive, err := l.StartOver()
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Dir(archive) != dir || !strings.HasPrefix(filepath.Base(archive), archivePrefix) {
			t.Fatalf("archive %s", archive)
		}
		// Every old file is there, as it was.
		kept := snap(t, archive)
		for name, raw := range before.files {
			want := raw
			if name == "000001.jsonl" {
				want = append(bytes.Clone(raw), "rubbish\n"...)
			}
			if !bytes.Equal(kept.files[name], want) {
				t.Errorf("%s in the archive differs", name)
			}
		}
		if !bytes.Equal(kept.files["anchor.json"], before.anchor) {
			t.Error("the old anchor is not in the archive")
		}

		var old commit
		mustDecode(t, before.files[headFile], &old)
		got := newest(t, l, 1)
		f1 := got[0].Fields
		if got[0].Kind != KindStartedOver || got[0].Vault != "prod" || f1["old_seq"] != "3" || f1["old_hash"] != old.Hash ||
			f1["sealed_seq"] != "3" || f1["sealed_hash"] != old.Hash || f1["archive"] != filepath.Base(archive) || !strings.Contains(f1["why"], "000001.jsonl:4") {
			t.Fatalf("first entry %s %v", got[0].Kind, f1)
		}
		if err := l.Healthy(); err != nil {
			t.Fatal(err)
		}
		appendKind(t, l, "secret.read")
		if rep := inspect(t, l); rep != (Report{Records: 2, Authenticated: 2, HeadMAC: HeadMACValid, Anchor: AnchorValid, Sealed: 2}) {
			t.Fatalf("report %+v", rep)
		}
		// A later start reads the new log and leaves the archive alone.
		l = openIn(t, dir, keys)
		appendKind(t, l, "lock")
		if rep := inspect(t, l); rep.Records != 3 || rep.Authenticated != 3 {
			t.Fatalf("report after reopen %+v", rep)
		}
		assertChain(t, dir)
		if _, err := l.StartOver(); !errors.Is(err, ErrNotDamaged) {
			t.Fatalf("the new log was set aside: %v", err)
		}
	})

	t.Run("a wiped log", func(t *testing.T) {
		t.Parallel()
		dir, _ := sealedLog(t, keys, 3)
		anchorWas := snap(t, dir).anchor
		snapshot{}.putLog(t, dir)
		l := openIn(t, dir, keys)
		// Found here, before any append ran into it.
		archive, err := l.StartOver()
		if err != nil {
			t.Fatal(err)
		}
		f1 := newest(t, l, 1)[0].Fields
		if f1["old_head"] != "missing" || f1["sealed_seq"] != "3" || !strings.Contains(f1["why"], "now empty") {
			t.Fatalf("first entry %v", f1)
		}
		if kept := snap(t, archive); !bytes.Equal(kept.files["anchor.json"], anchorWas) {
			t.Fatal("the old anchor is not in the archive")
		}
		appendKind(t, l, "unlock")
		if err := openIn(t, dir, keys).Verify(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("head deleted while the app runs", func(t *testing.T) {
		t.Parallel()
		dir, l := sealedLog(t, keys, 2)
		if err := os.Remove(filepath.Join(dir, headFile)); err != nil {
			t.Fatal(err)
		}
		if _, err := l.Append(Entry{Kind: "secret.read"}); !errors.Is(err, ErrDamaged) {
			t.Fatalf("append: %v", err)
		}
		if _, err := l.StartOver(); err != nil {
			t.Fatal(err)
		}
		f1 := newest(t, l, 1)[0].Fields
		if f1["old_head"] != "missing" || f1["sealed_seq"] != "2" {
			t.Fatalf("first entry %v", f1)
		}
		appendKind(t, l, "secret.read")
	})

	t.Run("twice in one second", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "prod")
		at := testEpoch()
		l, err := Open(dir, WithClock(func() time.Time { return at }), WithKeys(keys))
		if err != nil {
			t.Fatal(err)
		}
		var archives []string
		for range 2 {
			appendKind(t, l, "unlock")
			if err := os.Remove(filepath.Join(dir, headFile)); err != nil {
				t.Fatal(err)
			}
			a, err := l.StartOver()
			if err != nil {
				t.Fatal(err)
			}
			archives = append(archives, a)
		}
		if archives[0] == archives[1] {
			t.Fatalf("one folder for two logs: %v", archives)
		}
	})
}
