//go:build fakes && (darwin || linux) && cgo

package fido2

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/dlebee/credential-vault/apps/macos/native/fido2/internal/virt"
	port "github.com/dlebee/credential-vault/core/ports/fido2"
)

// These tests run the real libfido2 against software keys over its I/O
// hooks: framing, CBOR, ECDH, the PIN protocol and hmac-secret are
// libfido2's. No device, no window, no prompt.

const rp = "credential-vault.local"

var bg = context.Background()

func newKey() (*virt.Device, *atomic.Bool) {
	var touch atomic.Bool
	touch.Store(true)
	return virt.New(func() bool { return touch.Load() }), &touch
}

func salt(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func pinOf(pin string, asks *int) port.PINFunc {
	return func(context.Context, int) (string, error) { *asks++; return pin, nil }
}

func TestNoKeyPlugged(t *testing.T) {
	tok := NewVirtual()
	if tok.Present(bg) {
		t.Fatal("Present with no key")
	}
	if _, err := tok.Enroll(bg, rp, nil); !errors.Is(err, port.ErrNoKey) {
		t.Fatalf("enrol: %v", err)
	}
	if _, err := tok.Secret(bg, rp, port.Credential{ID: []byte{1}}, nil, salt(1)); !errors.Is(err, port.ErrNoKey) {
		t.Fatalf("secrets: %v", err)
	}
}

func TestEnrolAndSecrets(t *testing.T) {
	k, _ := newKey()
	tok := NewVirtual(k)
	if !tok.Present(bg) {
		t.Fatal("Present false")
	}
	c, err := tok.Enroll(bg, rp, nil)
	if err != nil || len(c.ID) == 0 || c.UV {
		t.Fatalf("enrol: %+v %v", c, err)
	}
	if k.Touches != 1 {
		t.Fatalf("enrol touches = %d, want 1", k.Touches)
	}
	a1, err := tok.Secret(bg, rp, c, nil, salt(1))
	if err != nil || len(a1) != 32 {
		t.Fatalf("secrets: %v", err)
	}
	a2, _ := tok.Secret(bg, rp, c, nil, salt(1))
	if !bytes.Equal(a1, a2) {
		t.Fatal("same salt, different secret")
	}
	b, _ := tok.Secret(bg, rp, c, nil, salt(2))
	if bytes.Equal(a1, b) {
		t.Fatal("two salts gave one secret")
	}
	if _, err := tok.Secret(bg, rp, c, nil, []byte{1, 2, 3}); err == nil {
		t.Fatal("short salt accepted")
	}
}

func TestNoTouch(t *testing.T) {
	k, touch := newKey()
	tok := NewVirtual(k)
	c, err := tok.Enroll(bg, rp, nil)
	if err != nil {
		t.Fatal(err)
	}
	touch.Store(false)
	if _, err := tok.Secret(bg, rp, c, nil, salt(1)); !errors.Is(err, port.ErrNotTouched) {
		t.Fatalf("secrets: %v", err)
	}
	if _, err := tok.Enroll(bg, rp, nil); !errors.Is(err, port.ErrNotTouched) {
		t.Fatalf("enrol: %v", err)
	}
}

// Two keys plugged in: the key that holds the credential answers, and the
// other is not touched and not asked for its PIN.
func TestSpareKeyAndWrongKey(t *testing.T) {
	a, _ := newKey()
	b, _ := newKey()
	b.SetPIN("9999")
	ca, err := NewVirtual(a).Enroll(bg, rp, nil)
	if err != nil {
		t.Fatal(err)
	}
	both := NewVirtual(b, a) // the PIN key is listed first
	asks := 0
	got, err := both.Secret(bg, rp, ca, pinOf("9999", &asks), salt(1))
	if err != nil || len(got) != 32 {
		t.Fatalf("two keys: %v", err)
	}
	if b.Touches != 0 || asks != 0 {
		t.Fatalf("the wrong key was touched (%d) or asked for its PIN (%d)", b.Touches, asks)
	}
	only := NewVirtual(b)
	if _, err := only.Secret(bg, rp, ca, nil, salt(1)); !errors.Is(err, port.ErrNoCredential) {
		t.Fatalf("only the other key: %v", err)
	}
	cb, err := NewVirtual(a).Enroll(bg, rp, nil) // a second credential on key a
	if err != nil {
		t.Fatal(err)
	}
	s1, _ := NewVirtual(a).Secret(bg, rp, ca, nil, salt(1))
	s2, _ := NewVirtual(a).Secret(bg, rp, cb, nil, salt(1))
	if bytes.Equal(s1, s2) {
		t.Fatal("two credentials share a secret")
	}
}

func TestPIN(t *testing.T) {
	k, _ := newKey()
	k.SetPIN("4821-lab")
	tok := NewVirtual(k)
	asks := 0
	if _, err := tok.Enroll(bg, rp, nil); !errors.Is(err, port.ErrPINNeeded) {
		t.Fatalf("enrol without a PIN func: %v", err)
	}
	c, err := tok.Enroll(bg, rp, pinOf("4821-lab", &asks))
	if err != nil || !c.UV || asks != 1 {
		t.Fatalf("enrol with PIN: %+v %v asks %d", c, err, asks)
	}
	s, err := tok.Secret(bg, rp, c, pinOf("4821-lab", &asks), salt(1))
	if err != nil || len(s) != 32 {
		t.Fatalf("secrets: %v", err)
	}
	s2, _ := tok.Secret(bg, rp, c, pinOf("4821-lab", &asks), salt(1))
	if !bytes.Equal(s, s2) {
		t.Fatal("PIN secret not stable")
	}
	if _, err := tok.Secret(bg, rp, c, nil, salt(1)); !errors.Is(err, port.ErrPINNeeded) {
		t.Fatalf("UV credential without a PIN func: %v", err)
	}
	// A wrong PIN is asked again with fewer retries, then the right one works.
	var seen []int
	n := 0
	ask := func(_ context.Context, retries int) (string, error) {
		seen = append(seen, retries)
		n++
		if n == 1 {
			return "wrong", nil
		}
		return "4821-lab", nil
	}
	got, err := tok.Secret(bg, rp, c, ask, salt(1))
	if err != nil || !bytes.Equal(got, s) || len(seen) != 2 || seen[0] != 8 || seen[1] != 7 {
		t.Fatalf("retry: %v %v", seen, err)
	}
	// The user gives up: not a blocked key.
	giveUp := func(context.Context, int) (string, error) { return "", context.Canceled }
	if _, err := tok.Secret(bg, rp, c, giveUp, salt(1)); !errors.Is(err, port.ErrPINInvalid) {
		t.Fatalf("give up: %v", err)
	}
	// Keep guessing until the key blocks.
	_, err = tok.Secret(bg, rp, c, func(context.Context, int) (string, error) { return "bad", nil }, salt(1))
	if !errors.Is(err, port.ErrPINBlocked) {
		t.Fatalf("blocked: %v", err)
	}
	if _, err := tok.Secret(bg, rp, c, pinOf("4821-lab", &asks), salt(1)); !errors.Is(err, port.ErrPINBlocked) {
		t.Fatalf("right PIN after block: %v", err)
	}
}

// A credential enrolled before the PIN existed keeps its secret after.
func TestPINSetLaterKeepsSecret(t *testing.T) {
	k, _ := newKey()
	tok := NewVirtual(k)
	c, _ := tok.Enroll(bg, rp, nil)
	before, _ := tok.Secret(bg, rp, c, nil, salt(1))
	k.SetPIN("1234")
	after, err := tok.Secret(bg, rp, c, nil, salt(1))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("secret changed after setting a PIN: %v", err)
	}
}

func TestCancelledContext(t *testing.T) {
	k, touch := newKey()
	tok := NewVirtual(k)
	c, _ := tok.Enroll(bg, rp, nil)
	touch.Store(false)
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if _, err := tok.Secret(ctx, rp, c, nil, salt(1)); err == nil {
		t.Fatal("cancelled context still answered")
	}
}
