package audit

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestTailReadsOnlyTheNewestSegments(t *testing.T) {
	t.Parallel()
	dir, l := openLog(t, 600)
	for i := 0; i < 40; i++ {
		if _, err := l.Append(Entry{Vault: "prod", Kind: "note", Fields: map[string]string{"n": strconv.Itoa(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	names, err := segmentNames(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) < 3 {
		t.Fatalf("want several segments, got %d", len(names))
	}
	// An earlier segment that cannot be parsed must not matter to a short tail.
	if err := os.WriteFile(filepath.Join(dir, names[0]), []byte("not a record\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := l.Tail(3)
	if err != nil {
		t.Fatalf("tail: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d entries, want 3", len(got))
	}
	for i, e := range got {
		if want := strconv.Itoa(39 - i); e.Fields["n"] != want {
			t.Fatalf("entry %d is n=%s, want %s", i, e.Fields["n"], want)
		}
	}
	if _, err := l.Tail(1000); err == nil {
		t.Fatal("a tail that reaches the damaged segment should fail")
	}
	if _, err := l.Tail(0); err == nil {
		t.Fatal("a tail of nothing should be refused")
	}
}
