package sealer

import (
	"context"
	"errors"
	"testing"

	port "github.com/dlebee/credential-vault/core/ports/sealer"
)

func withCaps(s *Sealer, c Capabilities) *Sealer {
	s.caps = func() Capabilities { return c }
	return s
}

// A password key reaches native with the password policy, and only when
// detection says the Mac password can be used.
func TestCreatePasswordKeyUsesThePasswordPolicy(t *testing.T) {
	var got []Policy
	s := withCaps(newWith(nopApprover{}, &policyRecorder{fakeNative: newFake(), got: &got}),
		Capabilities{SecureEnclave: true, Biometry: BiometryNone, BiometricsCode: laBiometryNotAvailable})
	ctx := context.Background()
	if err := s.PasswordAvailable(ctx); err != nil {
		t.Fatalf("available on a Mac without Touch ID: %v", err)
	}
	if _, err := s.CreatePasswordKey(ctx, "credential-vault"); err != nil {
		t.Fatal(err)
	}
	// Negative control: a Touch ID key from the same sealer is not one.
	if _, err := s.CreateKey(ctx, "credential-vault"); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != PolicyPassword || got[1] != PolicyTouchID {
		t.Fatalf("native saw %v", got)
	}
}

func TestPasswordKeyRefusedWithoutLoginPassword(t *testing.T) {
	var got []Policy
	s := withCaps(newWith(nopApprover{}, &policyRecorder{fakeNative: newFake(), got: &got}),
		Capabilities{SecureEnclave: true, Biometry: BiometryTouchID, OwnerAuthCode: laPasscodeNotSet})
	ctx := context.Background()
	if err := s.PasswordAvailable(ctx); !errors.Is(err, port.ErrNoPassword) {
		t.Fatalf("available: %v", err)
	}
	if _, err := s.CreatePasswordKey(ctx, "credential-vault"); !errors.Is(err, port.ErrNoPassword) {
		t.Fatalf("create: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("a key was made: %v", got)
	}
}

func TestPasswordKeyRefusedWithoutEnclaveOrOnUnknownError(t *testing.T) {
	for name, c := range map[string]Capabilities{
		"no enclave":    {},
		"unknown error": {SecureEnclave: true, Biometry: BiometryTouchID, OwnerAuthCode: laOther},
	} {
		var got []Policy
		s := withCaps(newWith(nopApprover{}, &policyRecorder{fakeNative: newFake(), got: &got}), c)
		err := s.PasswordAvailable(context.Background())
		if err == nil || errors.Is(err, port.ErrNoPassword) {
			t.Fatalf("%s: available = %v", name, err)
		}
		if _, err := s.CreatePasswordKey(context.Background(), "credential-vault"); err == nil || len(got) != 0 {
			t.Fatalf("%s: key made: %v %v", name, err, got)
		}
	}
}
