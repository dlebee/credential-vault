//go:build fakes

package engine_test

import (
	"context"
	"os"
	"path/filepath"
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

// After its plugins' tools were asked about or installed, the vault gets
// the whole list and removes what is not on it: a program a daemon left
// in the tools folder is gone, and the activity log says entries were
// removed.
func TestVaultRemovesToolsNoPluginAsksFor(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	h.guestMu.Lock()
	tools := filepath.Join(h.guestDirs["prod"], "tools")
	h.guestMu.Unlock()
	if err := os.MkdirAll(tools, 0o700); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(tools, "sh")
	if err := os.WriteFile(planted, []byte("not the shell"), 0o755); err != nil {
		t.Fatal(err)
	}
	if n := countKind(t, h, "prod", engine.KindToolsUnlisted); n != 0 {
		t.Fatalf("entries were removed from an empty vault (%d)", n)
	}
	// Installing a plugin pushes its files and sends the list again.
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(planted); !os.IsNotExist(err) {
		t.Fatalf("a program no plugin asks for stayed in the vault's tools: %v", err)
	}
	rows, err := h.eng.Audit("prod", audit.Filter{Kind: engine.KindToolsUnlisted})
	if err != nil || len(rows) != 1 || rows[0].Fields["removed"] != "1" {
		t.Fatalf("activity log after the removal: %+v %v", rows, err)
	}
}

// The first unlock marks the vault's record: from then on a tool the app
// holds no digest for is never asked about, so the vault cannot have it
// taken as found.
func TestRecordSaysTheVaultsAnswersWereTakenOnce(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	raw, err := os.ReadFile(h.eng.ToolRecordPath("prod"))
	if err != nil || !strings.Contains(string(raw), `"adopted":true`) || !strings.Contains(string(raw), `"mac":"`) {
		t.Fatalf("record after the first unlock: %s %v", raw, err)
	}
	// Taking the mark out is found by the MAC.
	if err := os.WriteFile(h.eng.ToolRecordPath("prod"), []byte(strings.Replace(string(raw), `"adopted":true,`, "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	h.eng.ToolRecord("prod", "kubectl", toolSum)
	if n := countKind(t, h, "prod", engine.KindToolRecordReset); n != 1 {
		t.Fatalf("a record with its mark removed was not set aside (%d)", n)
	}
}
