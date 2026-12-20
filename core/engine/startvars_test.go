package engine

import (
	"encoding/json"
	"testing"

	"github.com/dlebee/credential-vault/spec/protocol"
)

// A plugin installed with nothing picked in a list variable (Git with no
// hosts) used to be saved as null and then failed to start with
// "variable hosts is null".
func TestStartVariablesNeverNull(t *testing.T) {
	vars := startVariables(map[string][]string{"hosts": nil, "other": {"a"}})
	if _, err := json.Marshal(protocol.StartParams{Vault: "dev", Channels: map[string]protocol.Channel{}, Variables: vars}); err != nil {
		t.Fatalf("start params with an empty list: %v", err)
	}
	if vars["hosts"] == nil || len(vars["hosts"]) != 0 || vars["other"][0] != "a" {
		t.Fatalf("vars %#v", vars)
	}
}
