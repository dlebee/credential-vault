package sealer

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestSentinelsDistinct(t *testing.T) {
	sentinels := []error{ErrNotApproved, ErrKeyInvalidated, ErrUnknownKey}
	for i, a := range sentinels {
		if a == nil {
			t.Fatalf("sentinel %d is nil", i)
		}
		for j, b := range sentinels {
			if i == j {
				continue
			}
			if errors.Is(a, b) {
				t.Fatalf("%v matches %v", a, b)
			}
		}
	}
}

func TestDecisions(t *testing.T) {
	cases := []struct {
		name string
		d    Decision
	}{
		{"approved", Approved},
		{"cancelled", Cancelled},
		{"timed out", TimedOut},
	}
	seen := map[Decision]string{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.d == "" {
				t.Fatal("empty decision")
			}
		})
		if prev, ok := seen[tc.d]; ok {
			t.Fatalf("%s and %s share %q", prev, tc.name, tc.d)
		}
		seen[tc.d] = tc.name
	}
	if Approved == "" || Cancelled == Approved || TimedOut == Approved || TimedOut == Cancelled {
		t.Fatal("decisions are not distinct")
	}
}

func TestKeyRefJSON(t *testing.T) {
	in := KeyRef{ID: "abc", Label: "prod"}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"id":"abc","label":"prod"}`
	if string(b) != want {
		t.Fatalf("json %s", b)
	}
	var out KeyRef
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("round trip %+v", out)
	}
}
