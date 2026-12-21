//go:build fakes && (darwin || linux) && cgo

package fido2

import (
	"bytes"
	"errors"
	"testing"
	"time"

	port "github.com/dlebee/credential-vault/core/ports/fido2"
)

// The controlled key, through the real libfido2: plug and unplug, each
// touch mode, a PIN set from the control, and a blank replacement.
func TestControlledKey(t *testing.T) {
	tok, ctl := NewControlled()
	tok.timeoutMS = 3000
	if !tok.Present(bg) {
		t.Fatal("not plugged in at start")
	}
	ctl.Plug(false)
	if tok.Present(bg) {
		t.Fatal("present while unplugged")
	}
	if _, err := tok.Enroll(bg, rp, nil); !errors.Is(err, port.ErrNoKey) {
		t.Fatalf("enrol unplugged: %v", err)
	}
	ctl.Plug(true)

	// Ask: waits until the control answers.
	ctl.SetMode(TouchAsk)
	go func() {
		for i := 0; i < 200; i++ {
			if ctl.Status().Waiting {
				ctl.Answer(true)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	cred, err := tok.Enroll(bg, rp, nil)
	if err != nil {
		t.Fatalf("enrol after a touch on the control: %v", err)
	}
	ctl.SetMode(TouchAlways)
	a, err := tok.Secret(bg, rp, cred, nil, salt(1))
	if err != nil {
		t.Fatal(err)
	}
	b, err := tok.Secret(bg, rp, cred, nil, salt(1))
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("secret not stable: %v", err)
	}

	// Ask, declined: not touched.
	ctl.SetMode(TouchAsk)
	go func() {
		for i := 0; i < 200; i++ {
			if ctl.Status().Waiting {
				ctl.Answer(false)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	if _, err := tok.Secret(bg, rp, cred, nil, salt(1)); !errors.Is(err, port.ErrNotTouched) {
		t.Fatalf("declined touch: %v", err)
	}

	// A PIN set from the control is asked for when registering, as a
	// real key with a PIN does.
	ctl.SetMode(TouchAlways)
	ctl.SetPIN("4321")
	asks := 0
	if _, err := tok.Enroll(bg, rp, pinOf("4321", &asks)); err != nil || asks == 0 {
		t.Fatalf("enrol with a PIN: %v asks %d", err, asks)
	}
	tok.Clear() // the token the right PIN gave would stand in for the PIN
	bad := 0
	if _, err := tok.Enroll(bg, rp, pinOf("0000", &bad)); err == nil {
		t.Fatal("enrolled with a wrong PIN")
	}
	if s := ctl.Status(); !s.PINSet || s.Retries >= 8 || s.Assertions == 0 {
		t.Fatalf("status %+v", s)
	}

	// A blank key no longer knows the credential.
	ctl.Replace()
	if _, err := tok.Secret(bg, rp, cred, nil, salt(1)); err == nil {
		t.Fatal("a blank key answered for the old credential")
	}
	if s := ctl.Status(); s.PINSet {
		t.Fatalf("blank key still has a PIN: %+v", s)
	}
}
