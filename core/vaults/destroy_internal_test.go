//go:build fakes

package vaults

import (
	"os"
	"testing"
	"time"
)

func drain(m *Manager) []Event {
	var out []Event
	for {
		select {
		case e := <-m.Events():
			out = append(out, e)
		default:
			return out
		}
	}
}

func hasEvent(es []Event, kind EventKind, name string) bool {
	for _, e := range es {
		if e.Kind == kind && e.Name == name {
			return true
		}
	}
	return false
}

func (r *rig) open1(name string) {
	r.t.Helper()
	k, err := r.m.Unlock(ctxb, name, "unlock "+name, time.Minute)
	if err != nil {
		r.t.Fatal(err)
	}
	wipe(k)
}

func (r *rig) isOpen(name string) bool {
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	return r.m.windows[name] != nil
}

// What can refuse a destroy is asked before the hook that stops the
// vault's machine: a destroy that cannot go on leaves the vault running.
func TestDestroyAsksWhatCanFailBeforeTheStop(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	r.open1("dev")
	// The vault's file goes missing while the prompt is up.
	r.enc.onUnwrap = func() { _ = os.Remove(vaultPath(r.root, "dev")) }
	stopped := false
	err := r.m.DestroyAfter(ctxb, "dev", "Destroy vault dev", func() { stopped = true })
	r.enc.onUnwrap = nil
	if err == nil {
		t.Fatal("destroy went on without the vault's file")
	}
	if stopped {
		t.Fatal("the machine was stopped for a destroy that could not go on")
	}
	if !r.isOpen("dev") {
		t.Fatal("the vault's window was closed although nothing was stopped")
	}
}

// A destroy that fails after the hook stopped the machine does not leave
// the vault looking open.
func TestDestroyThatFailsAfterTheStopLeavesTheVaultLocked(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	r.open1("dev")
	drain(r.m)
	stopped := false
	err := r.m.DestroyAfter(ctxb, "dev", "Destroy vault dev", func() {
		stopped = true
		_ = os.Remove(vaultPath(r.root, "dev"))
	})
	if err == nil || !stopped {
		t.Fatalf("destroy: %v, stopped %v", err, stopped)
	}
	if r.isOpen("dev") {
		t.Fatal("the vault still counts as open although its machine was stopped")
	}
	if !hasEvent(drain(r.m), EventLocked, "dev") {
		t.Fatal("nobody was told the vault is locked")
	}
}

func TestDestroyAllThatFailsAfterTheStopLeavesVaultsLocked(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev", "prod")
	r.open1("dev")
	r.open1("prod")
	drain(r.m)
	err := r.m.DestroyAllAfter(ctxb, "Destroy all vaults", func() {
		r.write("identity.json", []byte("{")) // unreadable from here on
	})
	if err == nil {
		t.Fatal("destroy all went on with an unreadable identity.json")
	}
	if r.isOpen("dev") || r.isOpen("prod") {
		t.Fatal("vaults still count as open although their machines were stopped")
	}
	es := drain(r.m)
	if !hasEvent(es, EventLocked, "dev") || !hasEvent(es, EventLocked, "prod") {
		t.Fatalf("events: %+v", es)
	}
}
