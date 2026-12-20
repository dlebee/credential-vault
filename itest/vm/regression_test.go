//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/vaults"
)

// TestCreateVaultEmptyDiskUnlocks is the empty-disk regression: CreateVault
// leaves a zero-length disk file, and Unlock must format it and boot.
func TestCreateVaultEmptyDiskUnlocks(t *testing.T) {
	h := NewHarness(t)
	h.CreateVault("empty")
	assertEmptyDisk(t, h.Root, "empty")
	h.Unlock("empty", "unlock empty")
	if got := h.vaultState("empty"); got != "open" {
		t.Fatalf("state %s, want open", got)
	}
	h.Lock("empty")
	h.Destroy("empty")
}

// TestLockDuringStartLeavesNoStaleSession locks while Unlock is still
// starting the VM. The callback of UnlockAfterApproval runs after Touch ID
// and before the VM starts, which is the window the stale-session bug hit.
func TestLockDuringStartLeavesNoStaleSession(t *testing.T) {
	h := NewHarness(t)
	h.CreateVault("race")

	h.Approve(1)
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		done <- h.Engine.UnlockAfterApproval(ctx, "race", "unlock race", 0, func() {
			close(started)
		})
	}()

	select {
	case <-started:
	case err := <-done:
		t.Fatalf("unlock finished before approval callback: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("approval callback did not run")
	}

	if err := h.Engine.Lock("race"); err != nil {
		t.Fatalf("lock during start: %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Logf("unlock after lock during start: %v", err)
		}
	case <-time.After(2 * time.Minute):
		t.Fatal("unlock did not return after Lock during start")
	}

	if got := h.vaultState("race"); got == "open" {
		t.Fatal("vault stayed open after Lock during start")
	}
	if m := h.Hyper.machine("race"); m != nil {
		select {
		case <-m.Done():
		default:
			if m.State() == "running" || m.State() == "starting" {
				t.Fatalf("stale VM still %s after Lock during start", m.State())
			}
		}
	}

	h.Unlock("race", "unlock race after lock during start")
	if got := h.vaultState("race"); got != "open" {
		t.Fatalf("next Unlock: state %s, want open", got)
	}
	h.Lock("race")
	h.Destroy("race")
}

// TestConfigureUnlockWindowThenRelock changes the unlock window of an
// open vault, then locks and unlocks again.
func TestConfigureUnlockWindowThenRelock(t *testing.T) {
	h := NewHarness(t)
	h.CreateVault("window")
	h.Unlock("window", "unlock window")
	window := 30 * time.Minute
	h.Approve(1) // changing the unlock window asks Touch ID
	if err := h.Engine.Configure(context.Background(), "window", vaults.ConfigureOpts{UnlockFor: &window}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	list, err := h.Engine.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range list {
		if v.Name == "window" {
			found = true
			if v.UnlockFor != window {
				t.Fatalf("UnlockFor %s, want %s", v.UnlockFor, window)
			}
		}
	}
	if !found {
		t.Fatal("vault window missing from ListVaults")
	}
	h.Lock("window")
	h.Unlock("window", "unlock window after configure")
	if got := h.vaultState("window"); got != "open" {
		t.Fatalf("state %s after re-unlock, want open", got)
	}
	h.Lock("window")
	h.Destroy("window")
}
