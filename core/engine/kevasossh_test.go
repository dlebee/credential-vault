package engine

import (
	"slices"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/guest/kvod"
)

// Nothing of a sign-in is kept once it is over.
func TestKevasoSSHEnds(t *testing.T) {
	var s kevasoSSHStarted
	ended := 0
	s.until(func() { ended++ })
	s.close()
	s.close()
	if ended != 1 || len(s.ways) != 0 {
		t.Fatalf("ended %d times, %d kept", ended, len(s.ways))
	}
	if s.until(func() { ended++ }); ended != 2 || len(s.ways) != 0 {
		t.Fatalf("one that came late: %d, %d kept", ended, len(s.ways))
	}
}

// The app does not give up on a sign-in that the daemon can still be at.
func TestKevasoSSHForIsLongEnough(t *testing.T) {
	if slack := kevasoSSHFor - kvod.SSHSignInAtMost; slack < 2*time.Minute {
		t.Fatalf("only %s more than the daemon's %s", slack, kvod.SSHSignInAtMost)
	}
}

// A sign-in that ends while it begins leaves no grant, whichever came first.
func TestKevasoSSHBeginLeavesNoGrant(t *testing.T) {
	for _, during := range []string{"", "grant", "signIn"} {
		run, s := &pluginRun{}, &kevasoSSHStarted{}
		run.ssh.Store(s)
		var did []string
		step := func(name string) func() error {
			return func() error {
				if did = append(did, name); name == during {
					run.ssh.Store(nil)
				}
				return nil
			}
		}
		err := kevasoSSHBegin(run, s, step("grant"), step("signIn"), func() { _ = step("drop")() })
		want := map[string][]string{"": {"grant", "signIn"}, "grant": {"grant", "drop"}, "signIn": {"grant", "signIn", "drop"}}[during]
		if !slices.Equal(did, want) || (err != nil) != (during == "grant") {
			t.Errorf("over during %q: %v, %v", during, did, err)
		}
	}
}
