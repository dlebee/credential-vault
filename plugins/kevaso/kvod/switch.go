package main

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"
)

// switchWait is how long a request waits for the app to say whether the
// switch is on. The channel opens a moment before the app does, at unlock.
const switchWait = 10 * time.Second

// macSwitch is the person's switch for the tool in Terminal, as the app last
// said it. Until the app has said anything it counts as off.
type macSwitch struct {
	// file remembers "on" for a daemon that is started again while the vault
	// is open: the app does not say it again then. It is next to the control
	// socket, in memory, so it is gone when the vault locks.
	file string
	wait time.Duration

	setting sync.Mutex // held for the state and the file together
	mu      sync.Mutex
	known   bool
	on      bool
	ended   bool          // the plugin is being removed: it cannot go on again
	told    chan struct{} // closed once known
}

func newMacSwitch(controlSocket string) *macSwitch {
	s := &macSwitch{file: controlSocket + ".switch", wait: switchWait, told: make(chan struct{})}
	if raw, err := os.ReadFile(s.file); err == nil && string(raw) == "on" {
		s.say(true)
	}
	return s
}

func (s *macSwitch) say(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.on = on
	if !s.known {
		s.known = true
		close(s.told)
	}
}

// set takes the switch's new state.
func (s *macSwitch) set(on bool) error {
	s.setting.Lock()
	defer s.setting.Unlock()
	if on && s.ended {
		return errors.New("the plugin is being removed")
	}
	s.say(on)
	if on {
		// Without the file a daemon that is started again serves nothing until
		// the app speaks to it: no reason to fail here.
		_ = os.WriteFile(s.file, []byte("on"), 0o600)
		return nil
	}
	if err := os.Remove(s.file); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("the switch could not be saved in the vault")
	}
	return nil
}

// end switches off for good.
func (s *macSwitch) end() error {
	s.setting.Lock()
	s.ended = true
	s.setting.Unlock()
	return s.set(false)
}

// isOn reports whether the switch is on. It waits a little for the app's
// first word.
func (s *macSwitch) isOn(ctx context.Context) bool {
	timer := time.NewTimer(s.wait)
	defer timer.Stop()
	select {
	case <-s.told:
	case <-ctx.Done():
	case <-timer.C:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.on
}
