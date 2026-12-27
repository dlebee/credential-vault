//go:build windows

// Package prompt draws the app's own windows for secrets, recovery words, PINs
// and approvals. Nothing typed or shown here is ever in the web page. Screen
// capture programs do not see them (but see build_real.go).
package prompt

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	port "github.com/dlebee/credential-vault/core/ports/prompt"
)

// Windows implements core/ports/prompt and its optional parts.
type Windows struct {
	// Dark says which colours to use now; nil is light.
	Dark func() bool
	// Icon is the app's icon, a PNG.
	Icon []byte
}

var (
	_ port.Prompter     = (*Windows)(nil)
	_ port.Confirmer    = (*Windows)(nil)
	_ port.HostReviewer = (*Windows)(nil)
	_ port.PINAsker     = (*Windows)(nil)
)

func (w *Windows) dialog(width int32, title, heading, sub string) *dialog {
	d := &dialog{title: title + " - Credential Vault", dark: w.Dark != nil && w.Dark(), icon: w.Icon, width: width, drawn: drawn}
	d.add(&control{kind: kApp, text: "Credential Vault"})
	d.add(&control{kind: kHeading, text: heading})
	if sub != "" {
		d.add(&control{kind: kSub, text: sub})
	}
	return d
}

func (d *dialog) text(s string) {
	if strings.TrimSpace(s) != "" {
		d.add(&control{kind: kText, text: s})
	}
}

func (d *dialog) strong(s string) { d.add(&control{kind: kStrong, text: s}) }
func (d *dialog) small(s string)  { d.add(&control{kind: kSmall, text: s}) }

func (d *dialog) field(label string, secret bool) *control {
	d.add(&control{kind: kLabel, text: label})
	return d.add(&control{kind: kField, secret: secret})
}

func (d *dialog) cancelButton() {
	d.cancel = d.button("Cancel", quiet, func() { d.end(port.ErrCancelled) })
}

// AskSecret implements prompt.Prompter.
func (w *Windows) AskSecret(ctx context.Context, r port.Request) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	d := w.dialog(480, r.Plugin, r.Plugin+" wants "+article(r.Label)+" "+r.Label, "For vault "+r.Vault)
	d.strong(r.Reason)
	f := d.field(r.Label, true)
	d.drawn += ", not by the plugin"
	var out []byte
	d.cancelButton()
	d.button("Save to "+r.Vault, primary, func() {
		if !d.empty(f) {
			out = d.value(f)
			d.end(nil)
		}
	})
	err := d.run(ctx)
	return finish(err, out)
}

func article(noun string) string {
	if noun != "" && strings.ContainsRune("AEIOUaeiou", rune(noun[0])) {
		return "an"
	}
	return "a"
}

// finish hands over what was typed, or wipes it on any error.
func finish(err error, out []byte) ([]byte, error) {
	if err != nil {
		clear(out)
		return nil, err
	}
	return out, nil
}

// AskPIN implements prompt.PINAsker.
func (w *Windows) AskPIN(ctx context.Context, r port.PINRequest) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	d := w.dialog(440, "Security key PIN", "Enter your security key's PIN", "")
	d.strong(r.Reason)
	f := d.field("PIN", true)
	switch {
	case r.Retries == 1:
		d.add(&control{kind: kNotice, text: "1 try left before the key locks its PIN."})
	case r.Retries > 1 && r.Retries <= 3:
		d.add(&control{kind: kNotice, text: fmt.Sprintf("%d tries left before the key locks its PIN.", r.Retries)})
	case r.Retries > 3:
		d.small(fmt.Sprintf("%d tries left before the key locks its PIN.", r.Retries))
	default:
		d.small("The key checks the PIN; Credential Vault does not keep it.")
	}
	var out []byte
	d.cancelButton()
	d.button("Continue", primary, func() {
		if !d.empty(f) {
			out = d.value(f)
			d.end(nil)
		}
	})
	err := d.run(ctx)
	return finish(err, out)
}

// ConfirmApproval implements prompt.Confirmer.
func (w *Windows) ConfirmApproval(ctx context.Context, r port.ConfirmRequest) error {
	if err := r.Validate(); err != nil {
		return err
	}
	vault := ""
	if r.Vault != "" {
		vault = "For vault " + r.Vault
	}
	d := w.dialog(460, "Approve", "Approve with your "+r.Method, vault)
	d.strong(r.Reason)
	d.small("After Continue, Windows asks for your " + r.Method + ".")
	d.cancelButton()
	d.button("Continue", primary, func() { d.end(nil) })
	return d.run(ctx)
}

// ShowReason shows what a prompt of Windows' own is about, beside it: Windows
// cannot say. It has no buttons, the answer is given to Windows. Closing it
// ends the returned context, and with it Windows' prompt.
func (w *Windows) ShowReason(ctx context.Context, r port.ConfirmRequest) (during context.Context, done func()) {
	during, cancel := context.WithCancel(ctx)
	shown, hide := context.WithCancel(ctx)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-shown.Done():
			return
		case <-time.After(reasonDelay): // a key that only asks for its PIN is quicker
		}
		sub := ""
		if r.Vault != "" {
			sub = "For vault " + r.Vault
		}
		with := r.Method
		if with != "Windows Hello" {
			with = "your " + with
		}
		d := w.dialog(460, "Approve", "Approve with "+with, sub)
		d.beside = true
		d.strong(r.Reason)
		d.small("Answer in the Windows prompt. Cancel there, or close this window, to refuse.")
		if d.run(shown) != nil && shown.Err() == nil {
			cancel() // the person closed it
		}
	}()
	return during, func() {
		hide()
		<-finished
		cancel()
	}
}

const reasonDelay = 150 * time.Millisecond

// ReviewHosts implements prompt.HostReviewer.
func (w *Windows) ReviewHosts(ctx context.Context, r port.HostReview) error {
	if err := r.Validate(); err != nil {
		return err
	}
	count := fmt.Sprintf("%d addresses", len(r.Hosts))
	if len(r.Hosts) == 1 {
		count = "1 address"
	}
	d := w.dialog(560, "Review addresses", fmt.Sprintf("%s asks to let vault %s reach %s", r.Plugin, r.Vault, count), "")
	d.add(&control{kind: kAccent, text: "List " + r.Fingerprint + ". The approval that follows names this list."})
	d.add(&control{kind: kList, text: strings.Join(r.Hosts, "\r\n"), lines: min(max(len(r.Hosts), 3), 12)})
	if s := strings.TrimSpace(r.Reason); s != "" {
		d.add(&control{kind: kLabel, text: r.Plugin + "'s own words (not checked by Credential Vault):"})
		d.strong(s)
	}
	d.cancelButton()
	d.button("Continue", primary, func() { d.end(nil) })
	return d.run(ctx)
}

const hiddenWord = "•••••"

// ShowRecoveryCode implements prompt.Prompter.
func (w *Windows) ShowRecoveryCode(ctx context.Context, code []byte) error {
	groups, err := splitGroups(code)
	if err != nil {
		return err
	}
	d := w.dialog(560, "Recovery words", "Write down your 12 recovery words", "")
	d.text("If your unlock methods no longer open your vaults, these words bring them back. They open vaults without any of them, so keep them off this PC: on paper, or in a password manager on your phone. Write them in order. They are shown once and are not stored.")
	words := d.add(&control{kind: kWords, text: "12 recovery words, hidden"})
	for range groups {
		words.words = append(words.words, hiddenWord)
	}
	defer clear(words.words)
	var show, saved, copied, done *control
	ready := func() { d.enable(done, d.checked(saved)) }
	show = d.add(&control{kind: kButton, look: secondary, text: "Show (make sure no one is watching)", click: func() {
		var said strings.Builder // for screen readers
		for i, g := range groups {
			words.words[i] = string(g)
			fmt.Fprintf(&said, "%d. %s ", i+1, g)
		}
		d.setText(words, said.String())
		d.enable(saved, true)
		d.enable(copied, true)
		d.focus(saved)
		d.hide(show)
	}})
	saved = d.add(&control{kind: kCheck, off: true, text: "I've written it down somewhere that isn't this PC", click: func() { ready() }})
	copied = d.button("Copy", quiet, func() { d.copyText(formatRecovery(code)) })
	copied.off = true
	done = d.button("Continue", primary, func() { d.end(nil) })
	done.off = true
	d.firstRow = show
	return d.run(ctx)
}

// CheckRecoveryCode implements prompt.Prompter.
func (w *Windows) CheckRecoveryCode(ctx context.Context, code []byte) error {
	if _, err := splitGroups(code); err != nil {
		return err
	}
	a, b, err := pickTwoGroups()
	if err != nil {
		return err
	}
	return w.check(ctx, code, a, b)
}

func (w *Windows) check(ctx context.Context, code []byte, a, b int) error {
	d := w.dialog(520, "Check your backup", "Check your backup", "")
	d.text("Type two of the words from your copy, not from memory. A wrong answer means starting over with new words, so nothing half-saved is left.")
	fa, fb := d.field(fmt.Sprintf("Word %d", a), false), d.field(fmt.Sprintf("Word %d", b), false)
	for i, c := range d.items[len(d.items)-4:] { // beside each other
		c.column = 1 + i/2
	}
	if TestBuild {
		d.add(&control{kind: kButton, look: secondary, text: "Skip (test build)", click: func() { d.end(nil) }})
	}
	d.cancelButton()
	d.button("Confirm", primary, func() {
		if d.empty(fa) || d.empty(fb) {
			return
		}
		va, vb := d.value(fa), d.value(fb)
		ok := groupsMatch(code, a, b, va, vb)
		clear(va)
		clear(vb)
		if ok {
			d.end(nil)
		} else {
			d.end(port.ErrMismatch)
		}
	})
	return d.run(ctx)
}

// AskRecoveryCode implements prompt.Prompter.
func (w *Windows) AskRecoveryCode(ctx context.Context) ([]byte, error) {
	d := w.dialog(520, "Recover vaults", "Enter your 12 recovery words", "")
	d.text("In order, separated by spaces. The first four letters of each word are enough.")
	d.add(&control{kind: kLabel, text: "Recovery words"})
	f := d.add(&control{kind: kArea, lines: 3})
	problem := d.add(&control{kind: kStrong, text: "Type all 12 words."})
	var out []byte
	d.cancelButton()
	d.button("Recover", primary, func() {
		typed := d.value(f)
		if err := acceptRecovery(typed); err != nil {
			d.setText(f, string(typed)) // to correct it
			clear(typed)
			d.setText(problem, strings.TrimPrefix(err.Error(), "prompt: "))
			return
		}
		out = typed
		d.end(nil)
	})
	err := d.run(ctx)
	return finish(err, out)
}

// ShowPairingCode implements prompt.Prompter.
func (w *Windows) ShowPairingCode(ctx context.Context, name string, code []byte) error {
	if len(code) == 0 || strings.TrimSpace(name) == "" {
		return errors.New("prompt: nothing to pair")
	}
	d := w.dialog(560, "Pairing code", "Pairing code for "+name, "")
	d.text("Copy this code into the app you are pairing. Settings, MCP shows it again after your approval.")
	d.add(&control{kind: kCode, text: string(code)})
	d.button("Copy", quiet, func() { d.copyText(string(code)) })
	d.button("Continue", primary, func() { d.end(nil) })
	return d.run(ctx)
}

// narrow turns UTF-16 into UTF-8 without making a string of it.
func narrow(u []uint16) []byte {
	out := make([]byte, 0, len(u)*3)
	for i := 0; i < len(u); i++ {
		r := rune(u[i])
		if utf16.IsSurrogate(r) && i+1 < len(u) {
			if both := utf16.DecodeRune(r, rune(u[i+1])); both != utf8.RuneError {
				r = both
				i++
			}
		}
		out = utf8.AppendRune(out, r)
	}
	return out
}
