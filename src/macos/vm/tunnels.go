package vm

import (
	"io"
	"sync"
)

// tunnels tracks the egress tunnels that are open, so a rule change can cut
// the ones it no longer allows. The proxy checks rules only when a
// connection starts, and without this a tunnel opened under a rule outlives
// the rule's removal (lab e14, Q5).
type tunnels struct {
	mu sync.Mutex
	m  map[*tunnel]struct{}
}

type tunnel struct {
	target string
	conns  []io.Closer
	once   sync.Once
	cut    bool // closed because its rule went away
}

func (t *tunnel) close() {
	t.once.Do(func() {
		for _, c := range t.conns {
			c.Close()
		}
	})
}

// add registers an open tunnel to target; closing it closes conns.
func (ts *tunnels) add(target string, conns ...io.Closer) *tunnel {
	t := &tunnel{target: target, conns: conns}
	ts.mu.Lock()
	if ts.m == nil {
		ts.m = map[*tunnel]struct{}{}
	}
	ts.m[t] = struct{}{}
	ts.mu.Unlock()
	return t
}

// remove forgets a tunnel that ended; it reports whether a rule change cut it.
func (ts *tunnels) remove(t *tunnel) bool {
	ts.mu.Lock()
	delete(ts.m, t)
	cut := t.cut
	ts.mu.Unlock()
	return cut
}

// cutUnless closes every open tunnel whose target allowed no longer
// accepts, and returns their targets.
func (ts *tunnels) cutUnless(allowed func(target string) bool) []string {
	ts.mu.Lock()
	var cut []*tunnel
	for t := range ts.m {
		if !t.cut && !allowed(t.target) {
			t.cut = true
			cut = append(cut, t)
		}
	}
	ts.mu.Unlock()
	var out []string
	for _, t := range cut {
		t.close()
		out = append(out, t.target)
	}
	return out
}

// count is the number of open tunnels (for tests).
func (ts *tunnels) count() int {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return len(ts.m)
}
