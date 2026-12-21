// Package waiting tells listeners that the app is about to ask the person
// something: Touch ID, the Mac password, a security key, a passkey, a PIN,
// a confirmation or a recovery code. The UI bridge listens, so a command
// that is waiting on the person is never timed out as if it had hung.
//
// It is process-wide on purpose: a prompt can start deep inside a plugin
// call whose context does not carry the request that caused it.
package waiting

import "sync"

var (
	mu   sync.Mutex
	next int
	subs = map[int]func(){}
)

// Notify tells every listener that a prompt is starting. Call it just before
// a prompt is shown. Listeners run synchronously and must not block.
func Notify() {
	mu.Lock()
	fns := make([]func(), 0, len(subs))
	for _, fn := range subs {
		fns = append(fns, fn)
	}
	mu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

// Subscribe registers fn and returns a function that removes it.
func Subscribe(fn func()) func() {
	if fn == nil {
		return func() {}
	}
	mu.Lock()
	next++
	id := next
	subs[id] = fn
	mu.Unlock()
	return func() {
		mu.Lock()
		delete(subs, id)
		mu.Unlock()
	}
}
