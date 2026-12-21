//go:build manual && darwin && cgo

package fido2

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

// Real-key checks, run by a person with a security key plugged in:
//
//	make -C apps/macos/native fido2
//	go test -tags manual -count=1 -timeout 5m -v ./apps/macos/native/fido2 -run Manual
//
// The test registers a throw-away credential on the key (one credential
// slot is used, no resident key, nothing on disk), asks for the same secret twice,
// and checks them. It prints "LAB TEST: please TOUCH the key" before each
// touch. If the key has a PIN, set CV_LAB_PIN to it; the PIN is read from
// the environment and never printed.

func TestManualRealKey(t *testing.T) {
	tok := New()
	if !tok.Present(context.Background()) {
		t.Skip("no security key plugged in")
	}
	pin := os.Getenv("CV_LAB_PIN")
	ask := func(_ context.Context, retries int) (string, error) {
		if pin == "" {
			return "", fmt.Errorf("the key has a PIN: set CV_LAB_PIN (%d tries left)", retries)
		}
		p := pin
		pin = "" // one try: a wrong PIN must not burn the retries
		return p, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	fmt.Println("LAB TEST: please TOUCH the key to register a throw-away credential")
	c, err := tok.Enroll(ctx, "credential-vault.local", ask)
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	pin = os.Getenv("CV_LAB_PIN")
	s1 := bytes.Repeat([]byte{1}, 32)
	fmt.Println("LAB TEST: please TOUCH the key (one salt)")
	a, err := tok.Secret(ctx, "credential-vault.local", c, ask, s1)
	if err != nil {
		t.Fatalf("secret: %v", err)
	}
	pin = os.Getenv("CV_LAB_PIN")
	fmt.Println("LAB TEST: please TOUCH the key (same salt again)")
	b, err := tok.Secret(ctx, "credential-vault.local", c, ask, s1)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("same salt did not give the same secret: %v", err)
	}
	fmt.Println("LAB TEST: all checks passed")
}
