package engine

import (
	"sync"
	"time"
)

const (
	// auditBurst is how many audit entries a plugin, or the vault on its
	// behalf, may write in one go; auditEvery is how often one more is
	// allowed after that. A plugin records what a person did (signed in,
	// added a cluster), a few entries at a time. Past this the entries are
	// dropped, and one entry per auditReport says how many.
	auditBurst  = 30
	auditEvery  = 2 * time.Second
	auditReport = time.Minute
)

// auditGate is a token bucket for audit entries whose number someone other
// than the app decides.
type auditGate struct {
	mu       sync.Mutex
	started  bool
	tokens   float64
	last     time.Time
	dropped  int
	reported time.Time
}

// take reports whether one entry may be written now. report, when not
// zero, is how many entries were dropped since the last report: the caller
// writes one entry saying so.
func (g *auditGate) take(now time.Time) (ok bool, report int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.started {
		g.started, g.tokens, g.last = true, auditBurst, now
	}
	if gained := now.Sub(g.last); gained > 0 {
		g.tokens = min(auditBurst, g.tokens+float64(gained)/float64(auditEvery))
		g.last = now
	}
	if g.tokens >= 1 {
		g.tokens--
		ok = true
	} else {
		g.dropped++
	}
	if g.dropped > 0 && now.Sub(g.reported) >= auditReport {
		report, g.dropped, g.reported = g.dropped, 0, now
	}
	return ok, report
}
