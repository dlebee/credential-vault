//go:build fakes

package bridge_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An activity log that takes no entries is shown as damaged where the
// vault's activity is read, and one command sets it aside and starts a new
// one after an approval the engine words. A log with nothing wrong is left
// alone and nobody is asked.
func TestDamagedActivityLogIsShownAndStartedOver(t *testing.T) {
	h := newHarness(t)
	h.approve(1)
	if got := h.call("s1", "setup.start", "{}"); got["ok"] != true {
		t.Fatalf("setup %v", got)
	}
	h.approve(1)
	if got := h.call("c1", "vault.create", `{"name":"prod","unlockFor":"15m"}`); got["ok"] != true {
		t.Fatalf("create %v", got)
	}
	audit := func(id string) map[string]any {
		t.Helper()
		got := h.call(id, "activity.audit", `{"vault":"prod"}`)
		if got["ok"] != true {
			t.Fatalf("audit %v", got)
		}
		return got["result"].(map[string]any)
	}
	if res := audit("a1"); res["damaged"] != nil {
		t.Fatalf("a sound log is shown as damaged: %v", res["damaged"])
	}
	asked := len(h.bio.Requests())
	if got := h.call("r0", "activity.restartLog", `{"vault":"prod"}`); got["ok"] == true {
		t.Fatalf("a sound log was set aside: %v", got)
	}
	if len(h.bio.Requests()) != asked {
		t.Fatal("an approval was asked to set aside a sound log")
	}

	// Another program rewrites the log's head; the next entry fails and
	// the log takes none from then on.
	dir := filepath.Join(h.root, "audit", "prod")
	if err := os.WriteFile(filepath.Join(dir, "head.json"), []byte(`{"broken":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.AuditNote("prod", "test.probe", nil); err == nil {
		t.Fatal("the log still takes entries: nothing to check")
	}
	res := audit("a2")
	if why, _ := res["damaged"].(string); why == "" {
		t.Fatalf("a damaged log is not shown as damaged: %v", res)
	}

	// Refused: nothing changes.
	if got := h.call("r1", "activity.restartLog", `{"vault":"prod"}`); got["ok"] == true {
		t.Fatalf("the log was set aside without an approval: %v", got)
	}
	if res := audit("a3"); res["damaged"] == nil {
		t.Fatal("a refused request repaired the log")
	}
	h.approve(1)
	got := h.call("r2", "activity.restartLog", `{"vault":"prod"}`)
	if got["ok"] != true {
		t.Fatalf("restart %v", got)
	}
	reqs := h.bio.Requests()
	if want := "Set aside the activity log of vault prod and start a new one? The old one was changed outside the app or is damaged."; reqs[len(reqs)-1].Reason != want {
		t.Fatalf("approval says %q, want %q", reqs[len(reqs)-1].Reason, want)
	}
	aside, _ := got["result"].(map[string]any)["setAside"].(string)
	if !strings.HasPrefix(aside, dir) {
		t.Fatalf("the old files are in %q, want a folder inside %s", aside, dir)
	}
	if ents, err := os.ReadDir(aside); err != nil || len(ents) == 0 {
		t.Fatalf("nothing was kept of the old log: %v %v", ents, err)
	}
	res = audit("a4")
	if res["damaged"] != nil {
		t.Fatalf("the new log is shown as damaged: %v", res["damaged"])
	}
	entries := res["entries"].([]any)
	if len(entries) == 0 || entries[len(entries)-1].(map[string]any)["Kind"] != "log.started-over" {
		t.Fatalf("the new log does not start by saying so: %v", entries)
	}
	if err := h.eng.AuditNote("prod", "test.probe", nil); err != nil {
		t.Fatalf("the new log takes no entries: %v", err)
	}
}
