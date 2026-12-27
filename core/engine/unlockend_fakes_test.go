//go:build fakes

package engine_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/vaults"
)

// slowCreate is a hypervisor whose Create waits, while held, until it is
// let go or its context ends.
type slowCreate struct {
	inner vm.Hypervisor

	mu      sync.Mutex
	hold    bool
	entered chan struct{}
	release chan struct{}
}

func (s *slowCreate) holdNext() (entered <-chan struct{}, release func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hold = true
	s.entered, s.release = make(chan struct{}), make(chan struct{})
	rel := s.release
	return s.entered, func() { close(rel) }
}

func (s *slowCreate) Create(ctx context.Context, spec vm.Spec) (vm.Machine, error) {
	s.mu.Lock()
	hold, entered, release := s.hold, s.entered, s.release
	s.hold = false
	s.mu.Unlock()
	if hold {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.inner.Create(ctx, spec)
}

// A lock while an approved unlock is still starting the vault ends that
// unlock: it does not go on to boot a machine for a locked vault, the
// vault is not left "starting", and the next unlock works.
func TestLockEndsAnApprovedUnlock(t *testing.T) {
	slow := &slowCreate{}
	h := newHarness(t, func(cfg *engine.Config) {
		slow.inner = cfg.Hypervisor
		cfg.Hypervisor = slow
	})
	ms := watchMachines(t, h)
	h.setup()
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	entered, release := slow.holdNext()
	defer release()
	h.approve(1)
	done := make(chan error, 1)
	go func() { done <- h.eng.Unlock(context.Background(), "prod", "unlock prod", 0) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the unlock never reached the machine")
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	// The machine is still being made (nothing let it go): only the lock
	// can end the unlock.
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("an unlock ended by a lock reported a failure: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the unlock went on after the vault was locked")
	}
	if h.eng.UnlockUnderWay("prod") {
		t.Fatal("the vault is still starting after its unlock ended")
	}
	ms.mu.Lock()
	started := len(ms.by)
	ms.mu.Unlock()
	if started != 0 {
		t.Fatal("a machine was started for a vault that was locked")
	}
	list, err := h.eng.ListVaults()
	if err != nil || len(list) != 1 || list[0].State == "open" {
		t.Fatalf("after the lock: %+v %v", list, err)
	}

	// The next unlock is a real one: it asks and opens the vault.
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	if n := h.bio.Queued(); n != 0 {
		t.Fatalf("the next unlock did not ask: %d approvals left", n)
	}
	list, err = h.eng.ListVaults()
	if err != nil || len(list) != 1 || list[0].State != "open" {
		t.Fatalf("after the next unlock: %+v %v", list, err)
	}
}

// The window running out while the vault is still starting ends the
// unlock the same way.
func TestExpiryEndsAnApprovedUnlock(t *testing.T) {
	slow := &slowCreate{}
	h := newHarness(t, func(cfg *engine.Config) {
		slow.inner = cfg.Hypervisor
		cfg.Hypervisor = slow
	})
	h.setup()
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	entered, release := slow.holdNext()
	defer release()
	h.approve(1)
	done := make(chan error, 1)
	go func() { done <- h.eng.Unlock(context.Background(), "prod", "unlock prod", 0) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the unlock never reached the machine")
	}
	h.clock.Advance(16 * time.Minute)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the unlock went on after the vault's window ended")
	}
	if h.eng.UnlockUnderWay("prod") {
		t.Fatal("the vault is still starting after its unlock ended")
	}
}

// Destroying a vault ends an approved unlock of it that is still starting.
func TestDestroyEndsAnApprovedUnlock(t *testing.T) {
	slow := &slowCreate{}
	h := newHarness(t, func(cfg *engine.Config) {
		slow.inner = cfg.Hypervisor
		cfg.Hypervisor = slow
	})
	h.setup()
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	entered, release := slow.holdNext()
	defer release()
	h.approve(1)
	done := make(chan error, 1)
	go func() { done <- h.eng.Unlock(context.Background(), "prod", "unlock prod", 0) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the unlock never reached the machine")
	}
	h.approve(1)
	if err := h.eng.Destroy(context.Background(), "prod", ""); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the unlock went on after the vault was destroyed")
	}
}

// A lock that arrives while the vault's machine already runs and its
// plugins' files are being pushed stops the machine without the unlock
// going on to open the vault's channels and control connections.
func TestLockWhilePushingStopsTheMachine(t *testing.T) {
	var mu sync.Mutex
	var entered, release chan struct{}
	h := newHarness(t, func(cfg *engine.Config) {
		daemon := cfg.DaemonFile
		cfg.DaemonFile = func(plugin, name, installed string) (string, error) {
			mu.Lock()
			in, out := entered, release
			entered, release = nil, nil
			mu.Unlock()
			if in != nil {
				close(in)
				<-out
			}
			return daemon(plugin, name, installed)
		}
	})
	ms := watchMachines(t, h)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	closed := countKind(t, h, "prod", "engine.locked")

	in, out := make(chan struct{}), make(chan struct{})
	mu.Lock()
	entered, release = in, out
	mu.Unlock()
	h.approve(1)
	done := make(chan error, 1)
	go func() { done <- h.eng.Unlock(context.Background(), "prod", "unlock prod", 0) }()
	select {
	case <-in:
	case <-time.After(10 * time.Second):
		t.Fatal("the unlock never pushed the plugin's files")
	}
	if ms.stopped("prod") {
		t.Fatal("the machine is not running while its files are pushed")
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	close(out)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("an unlock ended by a lock reported a failure: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the unlock did not end")
	}
	if !ms.stopped("prod") {
		t.Fatal("the vault's machine still runs after the lock")
	}
	if n := countKind(t, h, "prod", "engine.locked"); n != closed {
		t.Fatalf("the unlock went on to open the vault after it was locked (%d more closes)", n-closed)
	}
	if helloAnswers(t, h) {
		t.Fatal("hello is served for a locked vault")
	}
}
