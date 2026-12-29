//go:build fakes

package engine_test

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/vaults"
)

// stuckClose makes machines whose egress listener hangs in Close until
// release is closed, the way a connection can hang in the system.
type stuckClose struct {
	inner   vm.Hypervisor
	release chan struct{}
}

func (s *stuckClose) Create(ctx context.Context, spec vm.Spec) (vm.Machine, error) {
	m, err := s.inner.Create(ctx, spec)
	if err != nil {
		return nil, err
	}
	return &stuckMachine{Machine: m, release: s.release}, nil
}

type stuckMachine struct {
	vm.Machine
	release chan struct{}
}

func (m *stuckMachine) Listen(port uint32) (net.Listener, error) {
	ln, err := m.Machine.Listen(port)
	if err != nil {
		return nil, err
	}
	return &stuckListener{Listener: ln, release: m.release}, nil
}

type stuckListener struct {
	net.Listener
	release chan struct{}
}

func (l *stuckListener) Close() error {
	<-l.release
	return l.Listener.Close()
}

// A connection that never closes does not keep a locked vault's machine
// running, an unlock meanwhile says what to do instead of waiting for good,
// and never starts a second machine on the same disk. Once the lock has
// finished, the vault opens again.
func TestALockThatHangsStopsTheMachineAndSaysSo(t *testing.T) {
	oldClose, oldWait := engine.CloseLimit, engine.ClosedWait
	engine.CloseLimit, engine.ClosedWait = 200*time.Millisecond, 300*time.Millisecond
	defer func() { engine.CloseLimit, engine.ClosedWait = oldClose, oldWait }()

	release := make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	h := newHarness(t, func(cfg *engine.Config) {
		cfg.Hypervisor = &stuckClose{inner: cfg.Hypervisor, release: release}
	})
	defer free()
	ms := watchMachines(t, h)
	h.setup()
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	locked := make(chan error, 1)
	go func() { locked <- h.eng.Lock("prod") }()
	if !within(5*time.Second, func() bool { return ms.stopped("prod") }) {
		t.Fatal("the machine of a locked vault kept running")
	}
	select {
	case <-locked:
		t.Fatal("the lock finished: nothing hung, so this proves nothing")
	default:
	}

	ms.mu.Lock()
	first := ms.by["prod"]
	ms.mu.Unlock()
	h.approve(1)
	err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0)
	if err == nil || !strings.Contains(err.Error(), "has not finished locking") {
		t.Fatalf("unlock while the lock hangs: %v", err)
	}
	ms.mu.Lock()
	second := ms.by["prod"]
	ms.mu.Unlock()
	if first != second {
		t.Fatal("a second machine started beside the one that is closing")
	}

	free()
	select {
	case <-locked:
	case <-time.After(10 * time.Second):
		t.Fatal("the lock never finished")
	}
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatalf("unlock after the lock finished: %v", err)
	}
}
