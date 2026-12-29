package kvod

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"strings"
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
	only    map[string]string // the clusters it is on for, and their CAs; nil is all
	ended   bool              // the plugin is being removed: it cannot go on again
	told    chan struct{}     // closed once known
}

func newMacSwitch(controlSocket string) *macSwitch {
	s := &macSwitch{file: controlSocket + ".switch", wait: switchWait, told: make(chan struct{})}
	raw, err := os.ReadFile(s.file)
	list, on := strings.CutPrefix(string(raw), "on")
	var only map[string]string
	if err == nil && on && (list == "" || json.Unmarshal([]byte(list), &only) == nil) {
		s.say(true, only)
	}
	return s
}

func (s *macSwitch) say(on bool, only map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.on, s.only = on, only
	if !s.known {
		s.known = true
		close(s.told)
	}
}

// set takes the switch's new state. only names the clusters it is on for, with
// their CAs; nil is all of them.
func (s *macSwitch) set(on bool, only map[string]string) error {
	s.setting.Lock()
	defer s.setting.Unlock()
	return s.change(on, only)
}

func (s *macSwitch) change(on bool, only map[string]string) error {
	if on && s.ended {
		return errors.New("the plugin is being removed")
	}
	s.say(on, only)
	if on && only == nil {
		// Without the file a daemon that is started again serves nothing until
		// the app speaks to it: no reason to fail here.
		_ = os.WriteFile(s.file, []byte("on"), 0o600)
		return nil
	}
	// Away first: a list that cannot be written must not leave a longer one.
	if err := os.Remove(s.file); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("the switch could not be saved in the vault")
	}
	if on {
		raw, _ := json.Marshal(only)
		_ = os.WriteFile(s.file, append([]byte("on"), raw...), 0o600)
	}
	return nil
}

// drop switches off for one cluster of the list.
func (s *macSwitch) drop(name string) error {
	s.setting.Lock()
	defer s.setting.Unlock()
	s.mu.Lock()
	_, there := s.only[name]
	left := maps.Clone(s.only)
	s.mu.Unlock()
	if !there {
		return nil
	}
	delete(left, name)
	return s.change(len(left) > 0, left)
}

// covers reports whether the switch is on for the cluster name with that CA.
func (s *macSwitch) covers(name, ca string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.on && ca != "" && s.only[name] == ca
}

// end switches off for good.
func (s *macSwitch) end() error {
	s.setting.Lock()
	s.ended = true
	s.setting.Unlock()
	return s.set(false, nil)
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
