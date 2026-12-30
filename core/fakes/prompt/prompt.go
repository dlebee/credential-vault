//go:build fakes

// Package prompt is a scripted secure prompt for tests (build tag fakes).
package prompt

import (
	"context"
	"errors"
	"fmt"
	"sync"

	port "github.com/dlebee/credential-vault/core/ports/prompt"
)

// Answer is one scripted prompt result.
type Answer struct {
	// Value is returned when Cancel is false. The fake copies it.
	Value []byte
	// Choose presses AskSecret's Choose button. Without such a button it is
	// an error.
	Choose bool
	// Cancel makes AskSecret or AskRecoveryCode return prompt.ErrCancelled.
	Cancel bool
	// Wait makes AskSecret stay open until its context ends, like a person
	// who never answers; it then returns the context's error.
	Wait bool
}

// Prompter is a fake secure prompt. Each AskSecret shows one Request and
// returns the next scripted Answer. An empty script returns ErrCancelled.
//
// ShowRecoveryCode records the code and confirms unless ShowCancel is set.
// AskRecoveryCode consumes Recovery answers; an empty script returns
// ErrCancelled.
//
// Prompter is safe for concurrent use. Do not copy it.
type Prompter struct {
	mu         sync.Mutex
	queue      []Answer
	shown      []port.Request
	last       []byte
	codes      [][]byte
	showCancel bool
	recovery   []Answer
	lastAsk    []byte
	checks     []CheckAnswer
	pairings   [][]byte
	pairCancel bool
	reviews    []port.HostReview
	reviewErr  error
	pins       []Answer
	pinShown   []port.PINRequest
	confirms   []bool
	confShown  []port.ConfirmRequest
	picks      []PickAnswer
	pickShown  []port.PickRequest
}

// PickAnswer is one scripted Pick result.
type PickAnswer struct {
	// Row is the name of the row to choose, the first with that name.
	Row string
	// Cancel dismisses the window.
	Cancel bool
	// Wait leaves it open until the context ends.
	Wait bool
}

// CheckAnswer is one scripted CheckRecoveryCode result.
type CheckAnswer struct {
	Mismatch bool
	Cancel   bool
}

// New returns a prompter with an empty script.
func New() *Prompter { return &Prompter{} }

var (
	_ port.Prompter     = (*Prompter)(nil)
	_ port.HostReviewer = (*Prompter)(nil)
	_ port.PINAsker     = (*Prompter)(nil)
	_ port.Confirmer    = (*Prompter)(nil)
	_ port.Picker       = (*Prompter)(nil)
)

// Script appends answers. AskSecret consumes them in order.
func (p *Prompter) Script(answers ...Answer) error {
	if p == nil {
		return errors.New("prompt: script: nil prompter")
	}
	p.mu.Lock()
	p.queue = append(p.queue, answers...)
	p.mu.Unlock()
	return nil
}

// ScriptRecovery appends answers for AskRecoveryCode.
func (p *Prompter) ScriptRecovery(answers ...Answer) error {
	if p == nil {
		return errors.New("prompt: script recovery: nil prompter")
	}
	p.mu.Lock()
	p.recovery = append(p.recovery, answers...)
	p.mu.Unlock()
	return nil
}

// ScriptCheck appends answers for CheckRecoveryCode. An empty script matches.
func (p *Prompter) ScriptCheck(answers ...CheckAnswer) error {
	if p == nil {
		return errors.New("prompt: script check: nil prompter")
	}
	p.mu.Lock()
	p.checks = append(p.checks, answers...)
	p.mu.Unlock()
	return nil
}

// SetShowCancel makes the next ShowRecoveryCode calls return ErrCancelled
// when cancel is true.
func (p *Prompter) SetShowCancel(cancel bool) error {
	if p == nil {
		return errors.New("prompt: nil prompter")
	}
	p.mu.Lock()
	p.showCancel = cancel
	p.mu.Unlock()
	return nil
}

// Requests returns a copy of every request that was shown.
func (p *Prompter) Requests() []port.Request {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]port.Request, len(p.shown))
	copy(out, p.shown)
	return out
}

// ShownCodes returns copies of every recovery code that was shown.
func (p *Prompter) ShownCodes() [][]byte {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([][]byte, len(p.codes))
	for i, c := range p.codes {
		out[i] = append([]byte(nil), c...)
	}
	return out
}

// AskSecret implements prompt.Prompter.
func (p *Prompter) AskSecret(ctx context.Context, req port.Request) ([]byte, error) {
	if p == nil {
		return nil, errors.New("prompt: nil prompter")
	}
	if ctx == nil {
		return nil, errors.New("prompt: nil context")
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.shown = append(p.shown, req)
	var ans Answer
	if len(p.queue) == 0 {
		ans.Cancel = true
	} else {
		ans = p.queue[0]
		p.queue = p.queue[1:]
	}
	p.mu.Unlock()
	if ans.Wait {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if ans.Cancel {
		return nil, port.ErrCancelled
	}
	if ans.Choose {
		if req.Choose == "" {
			return nil, errors.New("prompt: there is no Choose button")
		}
		return nil, port.ErrChoose
	}
	out := append([]byte(nil), ans.Value...)
	p.mu.Lock()
	p.last = out
	p.mu.Unlock()
	return out, nil
}

// ShowRecoveryCode implements prompt.Prompter. The default is to confirm.
func (p *Prompter) ShowRecoveryCode(ctx context.Context, code []byte) error {
	if p == nil {
		return errors.New("prompt: nil prompter")
	}
	if ctx == nil {
		return errors.New("prompt: nil context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(code) == 0 {
		return errors.New("prompt: recovery code is empty")
	}
	p.mu.Lock()
	p.codes = append(p.codes, append([]byte(nil), code...))
	cancel := p.showCancel
	p.mu.Unlock()
	if cancel {
		return port.ErrCancelled
	}
	return nil
}

// AskRecoveryCode implements prompt.Prompter.
func (p *Prompter) AskRecoveryCode(ctx context.Context) ([]byte, error) {
	if p == nil {
		return nil, errors.New("prompt: nil prompter")
	}
	if ctx == nil {
		return nil, errors.New("prompt: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	var ans Answer
	if len(p.recovery) == 0 {
		ans.Cancel = true
	} else {
		ans = p.recovery[0]
		p.recovery = p.recovery[1:]
	}
	p.mu.Unlock()
	if ans.Cancel {
		return nil, port.ErrCancelled
	}
	out := append([]byte(nil), ans.Value...)
	p.mu.Lock()
	p.lastAsk = out
	p.mu.Unlock()
	return out, nil
}

// LastReturned is the slice last handed to the caller. The engine wipes
// that slice after writing the pipe, so a test can check it is zeros.
func (p *Prompter) LastReturned() []byte {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}

// CheckRecoveryCode implements prompt.Prompter. The default is to match.
func (p *Prompter) CheckRecoveryCode(ctx context.Context, code []byte) error {
	if p == nil {
		return errors.New("prompt: nil prompter")
	}
	if ctx == nil {
		return errors.New("prompt: nil context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(code) == 0 {
		return errors.New("prompt: recovery code is empty")
	}
	p.mu.Lock()
	var ans CheckAnswer
	if len(p.checks) > 0 {
		ans = p.checks[0]
		p.checks = p.checks[1:]
	}
	p.mu.Unlock()
	if ans.Cancel {
		return port.ErrCancelled
	}
	if ans.Mismatch {
		return port.ErrMismatch
	}
	return nil
}

// ShowPairingCode implements prompt.Prompter. The default is to confirm.
func (p *Prompter) ShowPairingCode(ctx context.Context, name string, code []byte) error {
	if p == nil {
		return errors.New("prompt: nil prompter")
	}
	if ctx == nil {
		return errors.New("prompt: nil context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if name == "" {
		return errors.New("prompt: pairing name is empty")
	}
	if len(code) == 0 {
		return errors.New("prompt: pairing code is empty")
	}
	p.mu.Lock()
	p.pairings = append(p.pairings, append([]byte(nil), code...))
	cancel := p.pairCancel
	p.mu.Unlock()
	if cancel {
		return port.ErrCancelled
	}
	return nil
}

// SetPairingCancel makes the next ShowPairingCode calls return ErrCancelled
// when cancel is true.
func (p *Prompter) SetPairingCancel(cancel bool) error {
	if p == nil {
		return errors.New("prompt: nil prompter")
	}
	p.mu.Lock()
	p.pairCancel = cancel
	p.mu.Unlock()
	return nil
}

// ShownPairingCodes returns copies of every pairing code that was shown.
func (p *Prompter) ShownPairingCodes() [][]byte {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([][]byte, len(p.pairings))
	for i, c := range p.pairings {
		out[i] = append([]byte(nil), c...)
	}
	return out
}

// LastAsked is the slice last handed out by AskRecoveryCode.
func (p *Prompter) LastAsked() []byte {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastAsk
}

// Queued reports how many scripted answers are still waiting.
func (p *Prompter) Queued() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.queue)
}

func (a Answer) String() string {
	if a.Cancel {
		return "cancel"
	}
	return fmt.Sprintf("value(%d)", len(a.Value))
}

// ReviewHosts implements prompt.HostReviewer. It records the review and
// continues unless SetReview set an answer.
func (p *Prompter) ReviewHosts(ctx context.Context, r port.HostReview) error {
	if p == nil {
		return errors.New("prompt: nil prompter")
	}
	if ctx == nil {
		return errors.New("prompt: nil context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.Validate(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if errors.Is(p.reviewErr, port.ErrUnavailable) {
		return p.reviewErr
	}
	r.Hosts = append([]string(nil), r.Hosts...)
	p.reviews = append(p.reviews, r)
	return p.reviewErr
}

// SetReview sets what ReviewHosts returns: nil to continue,
// prompt.ErrCancelled to cancel, or prompt.ErrUnavailable to act like a
// prompter that cannot show the window (nothing is recorded then).
func (p *Prompter) SetReview(err error) error {
	if p == nil {
		return errors.New("prompt: nil prompter")
	}
	p.mu.Lock()
	p.reviewErr = err
	p.mu.Unlock()
	return nil
}

// Reviews returns copies of every host review that was shown.
func (p *Prompter) Reviews() []port.HostReview {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]port.HostReview, len(p.reviews))
	for i, r := range p.reviews {
		r.Hosts = append([]string(nil), r.Hosts...)
		out[i] = r
	}
	return out
}

// ScriptPIN appends answers for AskPIN. An empty script cancels.
func (p *Prompter) ScriptPIN(answers ...Answer) error {
	if p == nil {
		return errors.New("prompt: script PIN: nil prompter")
	}
	p.mu.Lock()
	p.pins = append(p.pins, answers...)
	p.mu.Unlock()
	return nil
}

// PINRequests returns a copy of every PIN request that was shown.
func (p *Prompter) PINRequests() []port.PINRequest {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]port.PINRequest(nil), p.pinShown...)
}

// AskPIN implements port.PINAsker with the ScriptPIN answers.
func (p *Prompter) AskPIN(ctx context.Context, req port.PINRequest) ([]byte, error) {
	if p == nil {
		return nil, errors.New("prompt: nil prompter")
	}
	if ctx == nil {
		return nil, errors.New("prompt: nil context")
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.pinShown = append(p.pinShown, req)
	var ans Answer
	if len(p.pins) == 0 {
		ans.Cancel = true
	} else {
		ans = p.pins[0]
		p.pins = p.pins[1:]
	}
	p.mu.Unlock()
	if ans.Wait {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if ans.Cancel {
		return nil, port.ErrCancelled
	}
	return append([]byte(nil), ans.Value...), nil
}

// ScriptConfirm appends answers for ConfirmApproval: true continues, false
// cancels. An empty script continues, so a test only scripts a cancel.
func (p *Prompter) ScriptConfirm(answers ...bool) error {
	if p == nil {
		return errors.New("prompt: script confirm: nil prompter")
	}
	p.mu.Lock()
	p.confirms = append(p.confirms, answers...)
	p.mu.Unlock()
	return nil
}

// ConfirmRequests returns a copy of every approval confirmation shown.
func (p *Prompter) ConfirmRequests() []port.ConfirmRequest {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]port.ConfirmRequest(nil), p.confShown...)
}

// ConfirmApproval implements port.Confirmer with the ScriptConfirm answers.
func (p *Prompter) ConfirmApproval(ctx context.Context, req port.ConfirmRequest) error {
	if p == nil {
		return errors.New("prompt: nil prompter")
	}
	if ctx == nil {
		return errors.New("prompt: nil context")
	}
	if err := req.Validate(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	p.confShown = append(p.confShown, req)
	ok := true
	if len(p.confirms) > 0 {
		ok, p.confirms = p.confirms[0], p.confirms[1:]
	}
	p.mu.Unlock()
	if !ok {
		return port.ErrCancelled
	}
	return nil
}

// ScriptPick appends answers for Pick. An empty script cancels.
func (p *Prompter) ScriptPick(answers ...PickAnswer) error {
	if p == nil {
		return errors.New("prompt: script pick: nil prompter")
	}
	p.mu.Lock()
	p.picks = append(p.picks, answers...)
	p.mu.Unlock()
	return nil
}

// PickRequests returns a copy of every list that was shown.
func (p *Prompter) PickRequests() []port.PickRequest {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]port.PickRequest(nil), p.pickShown...)
}

// Pick implements port.Picker with the ScriptPick answers.
func (p *Prompter) Pick(ctx context.Context, req port.PickRequest) (int, error) {
	if p == nil {
		return 0, errors.New("prompt: nil prompter")
	}
	if ctx == nil {
		return 0, errors.New("prompt: nil context")
	}
	if err := req.Validate(); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	p.mu.Lock()
	p.pickShown = append(p.pickShown, req)
	ans := PickAnswer{Cancel: true}
	if len(p.picks) > 0 {
		ans, p.picks = p.picks[0], p.picks[1:]
	}
	p.mu.Unlock()
	if ans.Wait {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	if ans.Cancel {
		return 0, port.ErrCancelled
	}
	for i, r := range req.Rows {
		if r.Name == ans.Row {
			return i, nil
		}
	}
	return 0, fmt.Errorf("prompt: no row %q", ans.Row)
}
