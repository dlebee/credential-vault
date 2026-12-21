//go:build fakes && (darwin || linux) && cgo

package fido2

import (
	"sync"
	"time"

	"github.com/dlebee/credential-vault/apps/macos/native/fido2/internal/virt"
)

// TouchMode says how the controlled fake key answers a touch request.
type TouchMode string

const (
	TouchAlways TouchMode = "always" // touched at once
	TouchNever  TouchMode = "never"  // never touched: the operation times out
	TouchAsk    TouchMode = "ask"    // waits for Touch or Decline on the control
)

// askWait is how long an "ask" touch waits, under libfido2's 30 s timeout.
const askWait = 25 * time.Second

// Control drives one software security key for a test app: plug it in or
// out, choose how it answers a touch, set its PIN, or swap in a blank key.
// TEST BUILDS ONLY (tag fakes). Nothing here is a real key.
type Control struct {
	mu      sync.Mutex
	dev     *virt.Device
	plugged bool
	mode    TouchMode
	pinSet  bool
	waiting bool
	answer  chan bool
	// last counters read; the key is busy (locked) while a touch waits.
	retries, touches, assertions int
}

// Status is what the control page shows.
type Status struct {
	Plugged    bool      `json:"plugged"`
	Mode       TouchMode `json:"mode"`
	PINSet     bool      `json:"pinSet"`
	Retries    int       `json:"retries"`
	Touches    int       `json:"touches"`
	Assertions int       `json:"assertions"`
	Waiting    bool      `json:"waiting"`
}

// NewControlled returns a token over one software key, plugged in, that is
// touched at once, with no PIN, and the control that drives it.
func NewControlled() (*Token, *Control) {
	c := &Control{plugged: true, mode: TouchAlways}
	c.dev = virt.New(c.touch)
	return newVirtualFrom(c.current), c
}

func (c *Control) current() *virt.Device {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.plugged {
		return nil
	}
	return c.dev
}

// touch runs inside the key while libfido2 waits for it.
func (c *Control) touch() bool {
	c.mu.Lock()
	mode := c.mode
	if mode != TouchAsk {
		c.mu.Unlock()
		return mode == TouchAlways
	}
	ch := make(chan bool, 1)
	c.answer, c.waiting = ch, true
	c.mu.Unlock()
	var ok bool
	select {
	case ok = <-ch:
	case <-time.After(askWait):
	}
	c.mu.Lock()
	c.answer, c.waiting = nil, false
	c.mu.Unlock()
	return ok
}

// Plug connects or disconnects the key.
func (c *Control) Plug(on bool) { c.mu.Lock(); c.plugged = on; c.mu.Unlock() }

// SetMode sets how touches are answered.
func (c *Control) SetMode(m TouchMode) {
	if m != TouchAlways && m != TouchNever && m != TouchAsk {
		return
	}
	c.mu.Lock()
	c.mode = m
	c.mu.Unlock()
}

// Answer answers a waiting "ask" touch: true touches, false declines.
func (c *Control) Answer(ok bool) {
	c.mu.Lock()
	ch := c.answer
	c.mu.Unlock()
	if ch != nil {
		select {
		case ch <- ok:
		default:
		}
	}
}

// SetPIN sets the key's PIN out of band, as a person would with the key's
// own tool, and resets its tries.
func (c *Control) SetPIN(pin string) {
	c.mu.Lock()
	d := c.dev
	c.pinSet = true
	c.mu.Unlock()
	d.SetPIN(pin)
}

// Replace swaps in a blank key: no credentials, no PIN. What the app
// registered on the old one no longer answers.
func (c *Control) Replace() {
	d := virt.New(c.touch)
	c.mu.Lock()
	c.dev, c.pinSet = d, false
	c.mu.Unlock()
}

// Status reports the key's state.
func (c *Control) Status() Status {
	c.mu.Lock()
	d := c.dev
	s := Status{Plugged: c.plugged, Mode: c.mode, PINSet: c.pinSet, Waiting: c.waiting}
	c.mu.Unlock()
	// While the key is mid-operation (a touch waiting) it holds its own
	// lock: report the last counters instead of blocking.
	if r, t, a, ok := d.Snapshot(); ok {
		c.mu.Lock()
		c.retries, c.touches, c.assertions = r, t, a
		c.mu.Unlock()
	}
	c.mu.Lock()
	s.Retries, s.Touches, s.Assertions = c.retries, c.touches, c.assertions
	c.mu.Unlock()
	return s
}
