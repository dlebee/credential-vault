package protocol

import (
	"encoding/json"
	"testing"
)

// A switch flip is {"kind":"toggle","id":...,"on":bool}: on is required,
// survives a round trip, and no other kind may carry it.
func TestUIToggle(t *testing.T) {
	var p UIParams
	if err := json.Unmarshal([]byte(`{"kind":"toggle","id":"gh-mac","on":false}`), &p); err != nil {
		t.Fatal(err)
	}
	if p.Kind != UIToggle || p.ID != "gh-mac" || p.On == nil || *p.On {
		t.Fatalf("decoded %+v", p)
	}
	raw, err := json.Marshal(p)
	if err != nil || string(raw) != `{"id":"gh-mac","kind":"toggle","on":false}` {
		t.Fatalf("encoded %s %v", raw, err)
	}
	for _, bad := range []string{
		`{"kind":"toggle","id":"gh-mac"}`,
		`{"kind":"toggle","on":true}`,
		`{"kind":"toggle","id":"gh-mac","on":"yes"}`,
		`{"kind":"click","id":"gh-mac","on":true}`,
		`{"kind":"toggle","id":"gh-mac","on":true,"rows":[]}`,
	} {
		var q UIParams
		if err := json.Unmarshal([]byte(bad), &q); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
