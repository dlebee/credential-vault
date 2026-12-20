package bridge_test

import (
	"context"
	"testing"

	"github.com/dlebee/credential-vault/core/bridge"
)

type fakeLimiter struct {
	st    bridge.FileLimitState
	sets  []int
	calls []string
}

func (f *fakeLimiter) State() (bridge.FileLimitState, error) { return f.st, nil }
func (f *fakeLimiter) Set(_ context.Context, n int, always bool) error {
	f.st.Soft, f.st.Always = n, always
	f.sets = append(f.sets, n)
	if always {
		f.calls = append(f.calls, "always")
	} else {
		f.calls = append(f.calls, "session")
	}
	return nil
}
func (f *fakeLimiter) Restore(context.Context) error {
	f.st.Soft, f.st.Always = f.st.Default, false
	f.calls = append(f.calls, "off")
	return nil
}

// The open-file limit commands: read, raise until restart or always, put
// back; values outside the bounds and unknown modes are refused before
// macOS is asked anything.
func TestFileLimitCommands(t *testing.T) {
	lim := &fakeLimiter{st: bridge.FileLimitState{Soft: 256, Hard: "unlimited", Recommended: 10240, Default: 256}}
	b, err := bridge.New(bridge.Config{Core: newStub(), ActivityEvery: -1, FileLimit: lim})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	mem := bridge.NewMemory()
	t.Cleanup(mem.Close)
	if err := b.Attach(mem); err != nil {
		t.Fatal(err)
	}
	got := call(t, mem, "1", "system.fileLimit", "")
	if r, _ := got["result"].(map[string]any); r["soft"] != float64(256) || r["recommended"] != float64(10240) {
		t.Fatalf("state %v", got)
	}
	got = call(t, mem, "2", "system.setFileLimit", `{"mode":"session","value":10240}`)
	if r, _ := got["result"].(map[string]any); r["soft"] != float64(10240) || r["always"] != false {
		t.Fatalf("session %v", got)
	}
	got = call(t, mem, "3", "system.setFileLimit", `{"mode":"always","value":10240}`)
	if r, _ := got["result"].(map[string]any); r["always"] != true {
		t.Fatalf("always %v", got)
	}
	got = call(t, mem, "4", "system.setFileLimit", `{"mode":"off"}`)
	if r, _ := got["result"].(map[string]any); r["soft"] != float64(256) || r["always"] != false {
		t.Fatalf("off %v", got)
	}
	for i, args := range []string{`{"mode":"session","value":100}`, `{"mode":"always","value":1000000}`, `{"mode":"forever","value":10240}`} {
		got = call(t, mem, "bad"+string(rune('a'+i)), "system.setFileLimit", args)
		if got["error"] == nil {
			t.Fatalf("%s accepted: %v", args, got)
		}
	}
	if len(lim.calls) != 3 || lim.calls[0] != "session" || lim.calls[1] != "always" || lim.calls[2] != "off" {
		t.Fatalf("calls %v", lim.calls)
	}
	_, mem2 := startBridge(t, newStub())
	if got := call(t, mem2, "5", "system.fileLimit", ""); got["error"] == nil {
		t.Fatalf("no limiter: %v", got)
	}
}
