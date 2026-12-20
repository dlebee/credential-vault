package agent

import (
	"encoding/json"
	"testing"
)

// Calls from the Mac (plugin.wasm through the app) must never reach a
// daemon's integration methods, which hand out tokens and kubeconfigs.
func TestIntegrationMethodFromAppRefused(t *testing.T) {
	refused := []string{
		`{"jsonrpc":"2.0","id":1,"method":"cv/git/v1/git-credential","params":{"host":"github.com"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"cv/kubernetes/v1/kubeconfig"}`,
		`{"jsonrpc":"2.0","id":1,"method":"status","method":"cv/git/v1/git-credential"}`,
		`{"jsonrpc":"2.0","id":1,"method":"cv/git/v1/git-credential","method":"status"}`,
		`{"jsonrpc":"2.0","id":1,"method":{"a":1}}`,
	}
	for _, m := range refused {
		if !integrationMethod(json.RawMessage(m)) {
			t.Errorf("allowed: %s", m)
		}
	}
	allowed := []string{
		`{"jsonrpc":"2.0","id":1,"method":"status"}`,
		`{"jsonrpc":"2.0","id":1,"method":"login","params":{"method":"a/b"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{}}`,
	}
	for _, m := range allowed {
		if integrationMethod(json.RawMessage(m)) {
			t.Errorf("refused: %s", m)
		}
	}
}
