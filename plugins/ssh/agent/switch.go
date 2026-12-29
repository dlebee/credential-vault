package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// switchWait is how long a request waits for the app to say whether the
// switch is on. The channel opens a moment before the app does, at unlock.
const switchWait = 10 * time.Second

// macSwitch is the person's switch for ssh on the computer, as the app last
// said it. Until the app has said anything it counts as off.
type macSwitch struct {
	// file remembers "on" for a daemon that is started again while the vault
	// is open: the app does not say it again then. It is next to the control
	// socket, in memory, so it is gone when the vault locks.
	file string
	// idFile has the id of the approval the switch is on with, on the vault's
	// own disk. The app's record of the switch is a file any program of the
	// person's can put back after they switched off: its id is not here then.
	idFile string
	wait   time.Duration

	mu    sync.Mutex
	known bool
	on    bool
	told  chan struct{} // closed once known
}

func newMacSwitch(controlSocket, data string) *macSwitch {
	s := &macSwitch{file: controlSocket + ".switch", idFile: filepath.Join(data, "switch"), wait: switchWait, told: make(chan struct{})}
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

// set takes the switch's new state and returns the one it has now. fresh is
// for an "on" the person has just approved; without it, "on" holds only with
// the id of the last approval.
func (s *macSwitch) set(on bool, id string, fresh bool) (bool, error) {
	if on && fresh {
		if id == "" {
			return s.off(errors.New("the switch has no id"))
		}
		if err := writeFile(s.idFile, id); err != nil {
			return s.off(err)
		}
	}
	if on {
		var kept string
		if raw, err := os.ReadFile(s.idFile); err == nil {
			_ = json.Unmarshal(raw, &kept)
		}
		if kept == "" || kept != id {
			return s.off(nil)
		}
		s.say(true)
		// Without the file a daemon that is started again serves nothing until
		// the app speaks to it: no reason to fail here.
		_ = os.WriteFile(s.file, []byte("on"), 0o600)
		return true, nil
	}
	return s.off(nil)
}

func (s *macSwitch) off(cause error) (bool, error) {
	s.say(false)
	for _, f := range []string{s.file, s.idFile} {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			cause = errors.Join(cause, errors.New("the switch could not be saved in the vault"))
		}
	}
	return false, cause
}

// ended forgets what a daemon that crashed would need: this one was stopped.
func (s *macSwitch) ended() { _ = os.Remove(s.file) }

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
	return s.now()
}

// now is the switch without the wait.
func (s *macSwitch) now() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.on
}
