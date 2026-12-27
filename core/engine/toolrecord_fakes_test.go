//go:build fakes

package engine_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
)

const (
	toolSum    = "1111111111111111111111111111111111111111111111111111111111111111"
	toolDigest = "2222222222222222222222222222222222222222222222222222222222222222"
	otherSum   = "3333333333333333333333333333333333333333333333333333333333333333"
)

// A record of installed tools that holds null, or anything that is not the
// record, does not stop the app: it is read as empty and written anew.
func TestToolRecordSurvivesAFileThatIsNotARecord(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	path := h.eng.ToolRecordPath("prod")
	for _, body := range []string{"null", "[]", "7", `"x"`, `{"tools":null}`, "{", ""} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := h.eng.ToolRecord("prod", "kubectl", toolSum); got != "" {
			t.Fatalf("%q was read as a record: %q", body, got)
		}
		h.eng.KeepToolRecord("prod", "kubectl", toolSum, toolDigest)
		if got := h.eng.ToolRecord("prod", "kubectl", toolSum); got != toolDigest {
			t.Fatalf("after %q the record was not written anew: %q", body, got)
		}
	}
}

// The record carries a MAC under the state key. One that another program
// rewrote, or wrote without a MAC, is set aside (the vault's own answer is
// then taken once more) and the activity log says so.
func TestToolRecordIsCheckedWithTheStateKey(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	h.eng.KeepToolRecord("prod", "kubectl", toolSum, toolDigest)
	path := h.eng.ToolRecordPath("prod")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"mac":"`) {
		t.Fatalf("the record has no MAC: %s", raw)
	}
	if got := h.eng.ToolRecord("prod", "kubectl", toolSum); got != toolDigest {
		t.Fatalf("an untouched record reads %q", got)
	}
	if n := countKind(t, h, "prod", engine.KindToolRecordReset); n != 0 {
		t.Fatalf("an untouched record was set aside %d times", n)
	}

	// Another program swaps the digest for one of its own.
	forged := strings.Replace(string(raw), toolDigest, otherSum, 1)
	if forged == string(raw) {
		t.Fatal("nothing to forge")
	}
	if err := os.WriteFile(path, []byte(forged), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := h.eng.ToolRecord("prod", "kubectl", toolSum); got != "" {
		t.Fatalf("a rewritten record was believed: %q", got)
	}
	rows, err := h.eng.Audit("prod", audit.Filter{Kind: engine.KindToolRecordReset})
	if err != nil || len(rows) != 1 || rows[0].Fields["reason"] == "" {
		t.Fatalf("activity log after a rewritten record: %+v %v", rows, err)
	}

	// A record in the earlier shape, with no MAC, is not believed either.
	if err := os.WriteFile(path, []byte(`{"tool/kubectl//`+toolSum+`/e3b0c44298fc1c14":"`+otherSum+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := h.eng.ToolRecord("prod", "kubectl", toolSum); got != "" {
		t.Fatalf("a record without a MAC was believed: %q", got)
	}
}

// When the app holds a record of a tool it saw installed and the vault no
// longer has exactly that, the activity log says the tool changed before
// it is installed again. A tool the app has no record of is just missing.
func TestChangedToolIsRecorded(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	ctx := context.Background()
	if h.eng.AgentHasTool(ctx, "prod", "kubectl", toolSum) {
		t.Fatal("the vault has a tool nobody installed")
	}
	if n := countKind(t, h, "prod", engine.KindToolChanged); n != 0 {
		t.Fatalf("a tool that was never installed was recorded as changed (%d)", n)
	}
	h.eng.KeepToolRecord("prod", "kubectl", toolSum, toolDigest)
	if h.eng.AgentHasTool(ctx, "prod", "kubectl", toolSum) {
		t.Fatal("the vault has a tool nobody installed")
	}
	rows, err := h.eng.Audit("prod", audit.Filter{Kind: engine.KindToolChanged})
	if err != nil || len(rows) != 1 || rows[0].Fields["name"] != "kubectl" || rows[0].Fields["kind"] != "tool" {
		t.Fatalf("activity log after a tool changed: %+v %v", rows, err)
	}
}
