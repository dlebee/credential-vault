//go:build windows

// Package prompt draws the app's own windows for secrets, recovery words, PINs
// and approvals. Nothing typed or shown here is ever in the web page. Screen
// capture programs see an empty window.
package prompt

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	port "github.com/dlebee/credential-vault/core/ports/prompt"
)

// Windows implements core/ports/prompt and its optional parts.
type Windows struct {
	// Dark says which colours to use now; nil is light.
	Dark func() bool
}

var (
	_ port.Prompter     = (*Windows)(nil)
	_ port.Confirmer    = (*Windows)(nil)
	_ port.HostReviewer = (*Windows)(nil)
	_ port.PINAsker     = (*Windows)(nil)
)

const drawn = "Drawn by Credential Vault"

func (w *Windows) dialog(title, heading string) *dialog {
	d := &dialog{title: title + " - Credential Vault", dark: w.Dark != nil && w.Dark()}
	d.add(&control{kind: kHeading, text: heading})
	return d
}

func (d *dialog) text(s string) {
	if strings.TrimSpace(s) != "" {
		d.add(&control{kind: kText, text: s})
	}
}

func (d *dialog) strong(s string) { d.add(&control{kind: kStrong, text: s}) }

func (d *dialog) field(label string, secret bool) *control {
	d.add(&control{kind: kLabel, text: label})
	return d.add(&control{kind: kField, secret: secret})
}

func (d *dialog) cancelButton() {
	d.cancel = d.button("Cancel", false, func() { d.end(port.ErrCancelled) })
}

// AskSecret implements prompt.Prompter.
func (w *Windows) AskSecret(ctx context.Context, r port.Request) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	d := w.dialog(r.Plugin, fmt.Sprintf("%s asks for: %s", r.Plugin, r.Label))
	d.strong("For vault " + r.Vault)
	d.text(r.Reason)
	f := d.field(r.Label, true)
	d.text(drawn + ", not by the plugin")
	var out []byte
	d.cancelButton()
	d.button("Save to "+r.Vault, true, func() {
		if !d.empty(f) {
			out = d.value(f)
			d.end(nil)
		}
	})
	err := d.run(ctx)
	return finish(err, out)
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
	d := w.dialog("Security key PIN", "Enter your security key's PIN")
	d.text(r.Reason)
	f := d.field("PIN", true)
	switch {
	case r.Retries == 1:
		d.strong("One try left. After a wrong PIN the key blocks its PIN.")
	case r.Retries > 1:
		d.text(fmt.Sprintf("%d tries left. The key checks the PIN; Credential Vault does not keep it.", r.Retries))
	default:
		d.text("The key checks the PIN; Credential Vault does not keep it.")
	}
	var out []byte
	d.cancelButton()
	d.button("Continue", true, func() {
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
	d := w.dialog("Approve", "Approve with your "+r.Method)
	if r.Vault != "" {
		d.strong("For vault " + r.Vault)
	}
	d.strong(r.Reason)
	d.text("After Continue, Windows asks for your " + r.Method + ". " + drawn + ".")
	d.cancelButton()
	d.button("Continue", true, func() { d.end(nil) })
	return d.run(ctx)
}

// ReviewHosts implements prompt.HostReviewer.
func (w *Windows) ReviewHosts(ctx context.Context, r port.HostReview) error {
	if err := r.Validate(); err != nil {
		return err
	}
	d := w.dialog("Review addresses", fmt.Sprintf("%s asks to reach %d addresses", r.Plugin, len(r.Hosts)))
	if len(r.Hosts) == 1 {
		d.items[0].text = r.Plugin + " asks to reach 1 address"
	}
	d.strong("From vault " + r.Vault)
	d.strong("List " + r.Fingerprint + ". The approval that follows names this list.")
	d.add(&control{kind: kList, text: strings.Join(r.Hosts, "\r\n"), lines: min(max(len(r.Hosts), 3), 12)})
	if s := strings.TrimSpace(r.Reason); s != "" {
		d.text("The plugin's own words: " + s)
	}
	d.cancelButton()
	d.button("Continue", true, func() { d.end(nil) })
	return d.run(ctx)
}

const hiddenWord = "••••••••"

// ShowRecoveryCode implements prompt.Prompter.
func (w *Windows) ShowRecoveryCode(ctx context.Context, code []byte) error {
	groups, err := splitGroups(code)
	if err != nil {
		return err
	}
	grid := func(show bool) string {
		var b strings.Builder
		for i, g := range groups {
			s := hiddenWord
			if show {
				s = string(g)
			}
			fmt.Fprintf(&b, "%2d. %-12s", i+1, s)
			if i%3 == 2 && i < len(groups)-1 {
				b.WriteString("\n")
			}
		}
		return b.String()
	}
	d := w.dialog("Recovery words", "Write down your 12 recovery words")
	d.text("If your unlock methods no longer open your vaults, these words bring them back. They open vaults without any of them, so keep them off this PC: on paper, or in a password manager on your phone. Write them in order. They are shown once and are not stored.")
	words := d.add(&control{kind: kWords, text: grid(false)})
	var saved, done *control
	seen := false
	ready := func() { d.enable(done, seen && d.checked(saved)) }
	saved = d.add(&control{kind: kCheck, text: "I've written it down somewhere that isn't this PC", click: func() { ready() }})
	d.text(drawn)
	d.button("Copy", false, func() { d.copyText(formatRecovery(code)) })
	d.button("Show (make sure no one is watching)", false, func() {
		seen = true
		d.setText(words, grid(true))
		ready()
	})
	done = d.button("Continue", true, func() { d.end(nil) })
	done.off = true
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
	d := w.dialog("Check your backup", "Check your backup")
	d.text("Type two of the words from your copy, not from memory. A wrong answer means starting over with new words, so nothing half-saved is left.")
	fa, fb := d.field(fmt.Sprintf("Word %d", a), false), d.field(fmt.Sprintf("Word %d", b), false)
	d.cancelButton()
	d.button("Confirm", true, func() {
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
	d := w.dialog("Recover vaults", "Enter your 12 recovery words")
	d.text("In order, separated by spaces. The first four letters of each word are enough.")
	d.add(&control{kind: kLabel, text: "Recovery words"})
	f := d.add(&control{kind: kArea, lines: 3})
	problem := d.add(&control{kind: kStrong, text: "Type all 12 words."})
	var out []byte
	d.cancelButton()
	d.button("Recover", true, func() {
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
	d := w.dialog("Pairing code", "Pairing code for "+name)
	d.text("Copy this code into the app you are pairing. Settings, MCP shows it again after your approval.")
	d.add(&control{kind: kList, text: string(code), lines: 2})
	d.button("Copy", false, func() { d.copyText(string(code)) })
	d.button("Continue", true, func() { d.end(nil) })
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
