package bridge

import (
	"errors"
	"sync"
)

// Memory is an in-process [Transport] for tests. It is safe for concurrent use.
type Memory struct {
	mu      sync.Mutex
	recv    func([]byte)
	sent    [][]byte
	waiters []chan []byte
	closed  bool
}

// NewMemory returns an empty in-memory transport.
func NewMemory() *Memory {
	return &Memory{}
}

// Send implements [Transport].
func (m *Memory) Send(msg []byte) error {
	if m == nil {
		return errors.New("bridge: nil memory transport")
	}
	cp := append([]byte(nil), msg...)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("bridge: transport closed")
	}
	m.sent = append(m.sent, cp)
	for _, w := range m.waiters {
		select {
		case w <- cp:
		default:
		}
	}
	return nil
}

// SetReceive implements [Transport].
func (m *Memory) SetReceive(fn func(msg []byte)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.recv = fn
	m.mu.Unlock()
}

// Inject delivers one UI-to-app message to the registered Receive callback.
func (m *Memory) Inject(msg []byte) {
	if m == nil {
		return
	}
	m.mu.Lock()
	fn := m.recv
	m.mu.Unlock()
	if fn != nil {
		fn(append([]byte(nil), msg...))
	}
}

// Sent returns a copy of every message the bridge has sent.
func (m *Memory) Sent() [][]byte {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([][]byte, len(m.sent))
	for i, b := range m.sent {
		out[i] = append([]byte(nil), b...)
	}
	return out
}

// Next waits for the next sent message, or returns ctx-less after the
// transport is closed. Callers that need a timeout should select.
func (m *Memory) Next() <-chan []byte {
	ch := make(chan []byte, 16)
	if m == nil {
		close(ch)
		return ch
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		close(ch)
		return ch
	}
	m.waiters = append(m.waiters, ch)
	return ch
}

// Close unblocks waiters. Further Send calls fail.
func (m *Memory) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.closed = true
	for _, w := range m.waiters {
		close(w)
	}
	m.waiters = nil
}
