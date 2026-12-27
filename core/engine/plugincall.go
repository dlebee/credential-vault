package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/spec/protocol"
)

// PluginCallLimit is how long plugin.wasm may run for one call (start, ui,
// a daemon's note, merge), not counting the time it waits on the app: a
// daemon's answer, a person at a prompt, a download. A screen is drawn
// from a few kilobytes of state, so 30 seconds is far more than an honest
// plugin uses and still ends a plugin that spins. What it waits on has its
// own limits, and all of it ends when the vault locks. A call that runs
// out stops the plugin until the vault is unlocked again. A var so tests
// can shorten it.
var PluginCallLimit = 30 * time.Second

// PluginStopLimit is how long a vault's plugins get, together, to run stop
// when the vault locks. By then the vault is already closed: this only
// bounds how long their last exports are waited for. Stop clears a few
// values and may write one export, so 3 seconds is generous. A var so
// tests can shorten it.
var PluginStopLimit = 3 * time.Second

// callLock lets one caller at a time into a plugin. Unlike a mutex, a wait
// for it can give up.
type callLock chan struct{}

func newCallLock() callLock { return make(callLock, 1) }

// Lock waits for the plugin until ctx ends. It reports whether the caller
// now holds the lock.
func (l callLock) Lock(ctx context.Context) bool {
	select {
	case l <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (l callLock) Unlock() { <-l }

// callBudget counts the time one call spends inside plugin.wasm. The count
// stands still while the plugin waits on the app (pause, resume). When the
// time is used up it cancels the call.
type callBudget struct {
	mu     sync.Mutex
	left   time.Duration
	since  time.Time
	timer  *time.Timer
	paused int
	ended  bool
	over   bool
	cancel context.CancelFunc
}

type budgetKey struct{}

func newCallBudget(limit time.Duration, cancel context.CancelFunc) *callBudget {
	b := &callBudget{left: limit, since: time.Now(), cancel: cancel}
	b.timer = time.AfterFunc(limit, b.expire)
	return b
}

func (b *callBudget) expire() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.paused > 0 || b.ended || time.Since(b.since) < b.left {
		return
	}
	b.over = true
	b.cancel()
}

func (b *callBudget) pause() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.paused == 0 {
		b.timer.Stop()
		b.left -= time.Since(b.since)
	}
	b.paused++
}

func (b *callBudget) resume() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.paused--
	if b.paused > 0 || b.ended {
		return
	}
	b.since = time.Now()
	if b.left <= 0 {
		b.over = true
		b.cancel()
		return
	}
	b.timer.Reset(b.left)
}

// end stops the count and reports whether the time ran out.
func (b *callBudget) end() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ended = true
	b.timer.Stop()
	return b.over
}

// waitOnApp stops the clock of the plugin call ctx belongs to until the
// returned func runs.
func waitOnApp(ctx context.Context) func() {
	b, _ := ctx.Value(budgetKey{}).(*callBudget)
	if b == nil {
		return func() {}
	}
	b.pause()
	return b.resume
}

// newPluginRun makes the record of one running plugin. asks ends what the
// plugin waits on (a person at a prompt, a daemon); ctx ends its calls.
func newPluginRun() *pluginRun {
	run := &pluginRun{mu: newCallLock()}
	run.asks, run.endAsks = context.WithCancel(context.Background())
	run.ctx, run.kill = context.WithCancel(context.Background())
	return run
}

// askContext is the context of one host call: it ends with the plugin's
// call, and when the vault locks or the plugin is stopped, even while the
// call that made it is still running.
func (run *pluginRun) askContext(ctx context.Context) (context.Context, func()) {
	hctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(run.asks, cancel)
	return hctx, func() {
		stop()
		cancel()
	}
}

// lock waits for the plugin until ctx ends or the plugin is stopped.
func (run *pluginRun) lock(ctx context.Context) error {
	wctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(run.ctx, cancel)
	defer func() {
		stop()
		cancel()
	}()
	if run.mu.Lock(wctx) {
		return nil
	}
	if run.ctx.Err() != nil {
		return errors.New("plugin is not running")
	}
	return ctx.Err()
}

// wasmCall runs one plugin.wasm method under PluginCallLimit. The call
// also ends when ctx does and when the plugin is stopped. The caller holds
// run.mu.
func (e *Engine) wasmCall(ctx context.Context, run *pluginRun, method string, params []byte) ([]byte, error) {
	if run == nil || run.wasm == nil {
		return nil, errors.New("plugin is not running")
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(run.ctx, cancel)
	defer stop()
	budget := newCallBudget(PluginCallLimit, cancel)
	raw, err := run.wasm.Call(context.WithValue(cctx, budgetKey{}, budget), method, params)
	if budget.end() {
		return nil, fmt.Errorf("plugin did not finish %s in %s and was stopped", method, PluginCallLimit)
	}
	return raw, err
}

// endPlugin gives a plugin until ctx ends to run stop, then closes it.
// What the plugin waits on is ended first, so a call that is under way can
// return. A plugin that is still busy when ctx ends is closed as it is.
// flush applies the exports stop wrote.
func (e *Engine) endPlugin(ctx context.Context, vault, id string, run *pluginRun, flush bool) {
	if run == nil || run.wasm == nil {
		return
	}
	run.endAsks()
	if run.mu.Lock(ctx) {
		if !run.stopped {
			if _, err := e.wasmCall(ctx, run, protocol.MethodStop, []byte(`{}`)); err != nil && ctx.Err() != nil {
				e.appendLog(LogLine{Vault: vault, Plugin: id, Level: "error", Message: "stop did not finish in time; the plugin was closed"})
			}
			if flush {
				e.flushExports(ctx, vault, id, run)
			}
			run.stopped = true
		}
		run.kill()
		_ = run.wasm.Close()
		run.mu.Unlock()
		return
	}
	e.appendLog(LogLine{Vault: vault, Plugin: id, Level: "error", Message: "the plugin was busy and was closed without stop"})
	run.kill()
	_ = run.wasm.Close()
}
