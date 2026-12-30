// Package prompt is the macOS native prompt for core/ports/prompt:
// the askSecret panel, the recovery-code sheet, and recovery-code entry.
//
// Build the Swift library first:
//
//	make -C apps/macos/native prompt
package prompt

import (
	"context"
	"errors"
	"github.com/dlebee/credential-vault/core/ports/waiting"
	"sync"
	"sync/atomic"

	port "github.com/dlebee/credential-vault/core/ports/prompt"
)

// ui is the native window surface. Tests substitute a fake.
type ui interface {
	askSecret(ctx context.Context, req port.Request) ([]byte, error)
	showRecovery(ctx context.Context, code []byte) error
	askRecovery(ctx context.Context) ([]byte, error)
	checkRecovery(ctx context.Context, groupA, groupB int) (typedA, typedB []byte, err error)
	showPairing(ctx context.Context, name string, code []byte) error
	reviewHosts(ctx context.Context, r port.HostReview) error
	askPIN(ctx context.Context, req port.PINRequest) ([]byte, error)
	confirmApproval(ctx context.Context, req port.ConfirmRequest) error
	pick(ctx context.Context, req port.PickRequest) (int, error)
}

// Prompter draws the native windows. Construct with New.
type Prompter struct {
	ui ui
	mu sync.Mutex
}

// New returns the AppKit prompter.
func New() port.Prompter {
	return &Prompter{ui: nativeUI{}}
}

var (
	_ port.Prompter     = (*Prompter)(nil)
	_ port.HostReviewer = (*Prompter)(nil)
	_ port.Picker       = (*Prompter)(nil)
)

func newWith(u ui) *Prompter {
	return &Prompter{ui: u}
}

func (p *Prompter) ready(ctx context.Context) error {
	if p == nil {
		return errors.New("prompt: nil prompter")
	}
	if ctx == nil {
		return errors.New("prompt: nil context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.ui == nil {
		return errors.New("prompt: no UI")
	}
	return nil
}

// AskSecret implements core/ports/prompt.Prompter. The typed value is
// returned as bytes. Internal copies are zeroed. The value is never logged.
func (p *Prompter) AskSecret(ctx context.Context, req port.Request) ([]byte, error) {
	waiting.Notify()
	if err := p.ready(ctx); err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	got, err := p.ui.askSecret(ctx, req)
	if err != nil {
		wipe(got)
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		wipe(got)
		return nil, err
	}
	return cloneAndWipe(got), nil
}

// AskPIN implements core/ports/prompt.PINAsker: a security key's PIN in a
// native window with secure keyboard entry. Internal copies are zeroed. The
// value is never logged.
func (p *Prompter) AskPIN(ctx context.Context, req port.PINRequest) ([]byte, error) {
	waiting.Notify()
	if err := p.ready(ctx); err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	got, err := p.ui.askPIN(ctx, req)
	if err != nil {
		wipe(got)
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		wipe(got)
		return nil, err
	}
	return cloneAndWipe(got), nil
}

// ConfirmApproval implements core/ports/prompt.Confirmer: it shows what an
// approval is for before a method that cannot show it is asked.
func (p *Prompter) ConfirmApproval(ctx context.Context, req port.ConfirmRequest) error {
	waiting.Notify()
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := req.Validate(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ui.confirmApproval(ctx, req); err != nil {
		return err
	}
	return ctx.Err()
}

// Pick implements core/ports/prompt.Picker: a list with a search field and,
// with groups, a menu.
func (p *Prompter) Pick(ctx context.Context, req port.PickRequest) (int, error) {
	waiting.Notify()
	if err := p.ready(ctx); err != nil {
		return 0, err
	}
	if err := req.Validate(); err != nil {
		return 0, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	i, err := p.ui.pick(ctx, req)
	if err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if i < 0 || i >= len(req.Rows) {
		return 0, errors.New("prompt: the window chose no row")
	}
	return i, nil
}

// ShowRecoveryCode implements core/ports/prompt.Prompter.
func (p *Prompter) ShowRecoveryCode(ctx context.Context, code []byte) error {
	waiting.Notify()
	if err := p.ready(ctx); err != nil {
		return err
	}
	if len(code) == 0 {
		return errors.New("prompt: recovery code is empty")
	}
	shown := []byte(formatRecovery(code))
	defer wipe(shown)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ui.showRecovery(ctx, shown)
}

// AskRecoveryCode implements core/ports/prompt.Prompter.
func (p *Prompter) AskRecoveryCode(ctx context.Context) ([]byte, error) {
	waiting.Notify()
	if err := p.ready(ctx); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	got, err := p.ui.askRecovery(ctx)
	if err != nil {
		wipe(got)
		return nil, err
	}
	if err := acceptRecovery(got); err != nil {
		wipe(got)
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		wipe(got)
		return nil, err
	}
	return cloneAndWipe(got), nil
}

// errCheckSkipped means the recovery check was skipped with the button a
// build asked for with [AllowSkippingRecoveryCheck].
var errCheckSkipped = errors.New("prompt: the recovery check was skipped")

var skipCheckLabel atomic.Pointer[string]

// AllowSkippingRecoveryCheck adds a quiet skip button, labelled label, at the
// left of the "Check your backup" window; choosing it counts as a passed
// check. Only test builds call it (with their own label); without it the
// window has no such button.
func AllowSkippingRecoveryCheck(label string) { skipCheckLabel.Store(&label) }

// CheckRecoveryCode implements core/ports/prompt.Prompter. Two groups are
// chosen at random. Both typed groups must match in constant time.
func (p *Prompter) CheckRecoveryCode(ctx context.Context, code []byte) error {
	if err := p.ready(ctx); err != nil {
		return err
	}
	if len(code) == 0 {
		return errors.New("prompt: recovery code is empty")
	}
	shown := []byte(formatRecovery(code))
	defer wipe(shown)
	groupA, groupB, err := pickTwoGroups()
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	typedA, typedB, err := p.ui.checkRecovery(ctx, groupA, groupB)
	defer wipe(typedA)
	defer wipe(typedB)
	if errors.Is(err, errCheckSkipped) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !groupsMatch(shown, groupA, groupB, typedA, typedB) {
		return port.ErrMismatch
	}
	return nil
}

// ShowPairingCode implements core/ports/prompt.Prompter.
func (p *Prompter) ShowPairingCode(ctx context.Context, name string, code []byte) error {
	waiting.Notify()
	if err := p.ready(ctx); err != nil {
		return err
	}
	if name == "" {
		return errors.New("prompt: pairing name is empty")
	}
	if len(code) == 0 {
		return errors.New("prompt: pairing code is empty")
	}
	shown := append([]byte(nil), code...)
	defer wipe(shown)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ui.showPairing(ctx, name, shown)
}

// ReviewHosts implements core/ports/prompt.HostReviewer: an app-drawn
// sheet that lists every address, one per line, the plugin's reason
// labeled as its words, and the list's fingerprint, with Continue and
// Cancel. Cancel is ErrCancelled.
func (p *Prompter) ReviewHosts(ctx context.Context, r port.HostReview) error {
	waiting.Notify()
	if err := p.ready(ctx); err != nil {
		return err
	}
	if err := r.Validate(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ui.reviewHosts(ctx, r)
}
