package vz

import (
	"fmt"
	"sync"

	"github.com/dlebee/credential-vault/core/ports/vm"
)

// life is the machine lifecycle, independent of Virtualization.framework.
type life struct {
	mu       sync.Mutex
	state    vm.State
	finished bool
	stopReq  bool
}

func newLife() *life {
	return &life{state: vm.Stopped}
}

func (l *life) State() vm.State {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.state
}

func (l *life) beginStart() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.finished || l.stopReq {
		return fmt.Errorf("vz: start: %w", vm.ErrDone)
	}
	if l.state != vm.Stopped {
		return fmt.Errorf("vz: start: %w", vm.ErrAlreadyStarted)
	}
	l.state = vm.Starting
	return nil
}

func (l *life) markRunning() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.finished || l.stopReq {
		return fmt.Errorf("vz: start: %w", vm.ErrDone)
	}
	if l.state != vm.Starting {
		return fmt.Errorf("vz: start: state %s", l.state)
	}
	l.state = vm.Running
	return nil
}

func (l *life) failStart() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.finished || l.stopReq {
		return
	}
	if l.state == vm.Starting {
		l.state = vm.Stopped
	}
}

func (l *life) beginStop() (already bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.finished {
		return true
	}
	l.stopReq = true
	if l.state == vm.Running || l.state == vm.Starting {
		l.state = vm.Stopping
	}
	return false
}

func (l *life) finish() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.finished = true
	l.stopReq = true
	l.state = vm.Stopped
}

func (l *life) done() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.finished
}

func (l *life) stopping() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stopReq || l.finished
}
