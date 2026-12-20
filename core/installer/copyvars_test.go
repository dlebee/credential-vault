package installer

import (
	"encoding/json"
	"testing"
)

// An empty list stays an empty list when recorded, never null.
func TestCopyVarsKeepsEmptyLists(t *testing.T) {
	raw, _ := json.Marshal(copyVars(map[string][]string{"hosts": {}}))
	if string(raw) != `{"hosts":[]}` {
		t.Fatalf("recorded %s", raw)
	}
}
