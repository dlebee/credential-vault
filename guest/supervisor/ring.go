package supervisor

import (
	"sync"
	"time"
)

// DefaultLogLines is the number of stdout and stderr lines kept per daemon.
const DefaultLogLines = 256

// MaxLogLine is the most bytes kept from a single stdout or stderr line.
// Longer lines are cut. The cut is still one log line.
const MaxLogLine = 8 << 10

const maxLogLines = 10000

// LogLine is one captured line of daemon output.
type LogLine struct {
	// Stream is "stdout" or "stderr".
	Stream string
	// Text is the line without its trailing newline. It is at most MaxLogLine
	// bytes and may contain bytes that are not valid UTF-8.
	Text string
	// Time is when the line was captured, from the supervisor clock.
	Time time.Time
}

// ring is a bounded log. The oldest line is dropped when it is full.
// A ring is safe for concurrent add and snapshot.
type ring struct {
	mu  sync.Mutex
	cap int
	buf []LogLine
}

func newRing(cap int) *ring {
	if cap <= 0 {
		cap = DefaultLogLines
	}
	return &ring{cap: cap}
}

func (r *ring) add(l LogLine) {
	if r == nil || r.cap <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, l)
	if len(r.buf) <= r.cap {
		return
	}
	extra := len(r.buf) - r.cap
	copy(r.buf, r.buf[extra:])
	for i := r.cap; i < len(r.buf); i++ {
		r.buf[i] = LogLine{}
	}
	r.buf = r.buf[:r.cap]
}

func (r *ring) snapshot() []LogLine {
	if r == nil {
		return []LogLine{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]LogLine, len(r.buf))
	copy(out, r.buf)
	return out
}
