package vz

import (
	"errors"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/vm"
)

func TestLifeStartStop(t *testing.T) {
	l := newLife()
	if l.State() != vm.Stopped {
		t.Fatal(l.State())
	}
	if err := l.beginStart(); err != nil {
		t.Fatal(err)
	}
	if l.State() != vm.Starting {
		t.Fatal(l.State())
	}
	if err := l.beginStart(); !errors.Is(err, vm.ErrAlreadyStarted) {
		t.Fatalf("%v", err)
	}
	if err := l.markRunning(); err != nil {
		t.Fatal(err)
	}
	if l.State() != vm.Running {
		t.Fatal(l.State())
	}
	if l.beginStop() {
		t.Fatal("first stop")
	}
	if l.State() != vm.Stopping {
		t.Fatal(l.State())
	}
	l.finish()
	if l.State() != vm.Stopped || !l.done() {
		t.Fatal(l.State(), l.done())
	}
	if err := l.beginStart(); !errors.Is(err, vm.ErrDone) {
		t.Fatalf("%v", err)
	}
}

func TestLifeFailedStartCanRetry(t *testing.T) {
	l := newLife()
	if err := l.beginStart(); err != nil {
		t.Fatal(err)
	}
	l.failStart()
	if l.State() != vm.Stopped || l.done() {
		t.Fatal(l.State(), l.done())
	}
	if err := l.beginStart(); err != nil {
		t.Fatal(err)
	}
}

func TestLifeStopDuringStart(t *testing.T) {
	l := newLife()
	if err := l.beginStart(); err != nil {
		t.Fatal(err)
	}
	if l.beginStop() {
		t.Fatal("stop")
	}
	if err := l.markRunning(); !errors.Is(err, vm.ErrDone) {
		t.Fatalf("%v", err)
	}
}
