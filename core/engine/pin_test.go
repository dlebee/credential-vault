package engine

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/fido2"
	"github.com/dlebee/credential-vault/core/ports/prompt"
)

type stubPIN struct {
	answer []byte
	err    error
	got    []prompt.PINRequest
	given  [][]byte
}

func (s *stubPIN) AskPIN(_ context.Context, req prompt.PINRequest) ([]byte, error) {
	s.got = append(s.got, req)
	if s.err != nil {
		return nil, s.err
	}
	b := append([]byte(nil), s.answer...)
	s.given = append(s.given, b)
	return b, nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func TestPINFromPrompt(t *testing.T) {
	ctx := context.Background()
	s := &stubPIN{answer: []byte("4821")}
	f := pinFromPrompt(s)
	pin, err := f(ctx, 7)
	if err != nil || pin != "4821" {
		t.Fatalf("pin %q, err %v", pin, err)
	}
	if s.got[0].Retries != 7 || s.got[0].Reason != pinReason {
		t.Fatalf("request %+v", s.got[0])
	}
	if !allZero(s.given[0]) {
		t.Fatal("the typed bytes were not wiped")
	}
	if _, err := f(ctx, -1); err != nil || s.got[1].Retries != 0 {
		t.Fatalf("unknown retries: %v, request %+v", err, s.got[1])
	}

	// Cancel: the key needs a PIN, so the method is not approved.
	_, err = pinFromPrompt(&stubPIN{err: prompt.ErrCancelled})(ctx, 8)
	if !errors.Is(err, fido2.ErrPINNeeded) || !errors.Is(err, prompt.ErrCancelled) {
		t.Fatalf("cancel: %v", err)
	}

	// A PIN no key accepts is refused before it reaches the key.
	for _, bad := range []string{"123", "", string(make([]byte, 64)), "\xff\xfe\xfd\xfc"} {
		s := &stubPIN{answer: []byte(bad)}
		if _, err := pinFromPrompt(s)(ctx, 8); !errors.Is(err, fido2.ErrPINInvalid) {
			t.Fatalf("%q: %v", bad, err)
		}
		if !allZero(s.given[0]) {
			t.Fatalf("%q: the refused bytes were not wiped", bad)
		}
	}
}

// The PIN window says who is asking and why, whatever the length: a reason
// that leaves no room for the key's name is shown without it.
func TestPINWindowSaysWhoAsks(t *testing.T) {
	ctx := fido2.WithKeyRole(fido2.WithKeyName(context.Background(), "Blue"), fido2.RoleCurrent)
	long := "unlock " + strings.Repeat("é", prompt.MaxFieldLen-7)
	for asked, want := range map[string]string{
		"unlock vault “dev” because Claude asked: “push”": "Unlock vault “dev” because Claude asked: “push” — Enter the PIN of your current security key “Blue”.",
		long: "U" + long[1:],
	} {
		s := &stubPIN{answer: []byte("4821")}
		if _, err := pinFromPrompt(s)(fido2.WithReason(ctx, asked), 8); err != nil {
			t.Fatal(err)
		}
		if s.got[0].Reason != want {
			t.Fatalf("%q", s.got[0].Reason)
		}
		if err := s.got[0].Validate(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSecurityKeyPINChoice(t *testing.T) {
	given := func(context.Context, int) (string, error) { return "given", nil }
	if f := securityKeyPIN(Config{SecurityKeys: nil, Prompt: nil}); f != nil {
		t.Fatal("a PIN function without security keys")
	}
	f := securityKeyPIN(Config{SecurityKeys: fakeToken{}, SecurityKeyPIN: given})
	if pin, _ := f(context.Background(), 1); pin != "given" {
		t.Fatal("the given PIN function was not used")
	}
	if f := securityKeyPIN(Config{SecurityKeys: fakeToken{}}); f != nil {
		t.Fatal("a PIN function with no prompt to ask")
	}
}

type fakeToken struct{ fido2.Token }
