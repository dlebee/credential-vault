//go:build darwin && cgo

package sealer

import (
	"bytes"
	"context"
	"testing"

	natbio "github.com/dlebee/credential-vault/apps/macos/native/biometric"
)

// Real Secure Enclave keys, no prompt: creating a key and wrapping to its
// public key never asks the person. Unwrap is not run here (it would show
// a system sheet); see manual_test.go.
func TestRealKeysOfEveryPolicyCreateAndWrapWithoutPrompt(t *testing.T) {
	if !ReadCapabilities().SecureEnclave {
		t.Skip("no Secure Enclave")
	}
	t.Setenv("CV_HOME", t.TempDir())
	s := New(natbio.New()).(*Sealer)
	ctx := context.Background()
	for _, p := range []Policy{PolicyTouchID, PolicyPassword} {
		ref, err := s.CreateKeyWithPolicy(ctx, "lab-policy-test", p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		_, _, got, err := readKeyRecord(ref.ID, ref.Label)
		if err != nil || got != p {
			t.Fatalf("%s: stored %q, %v", p, got, err)
		}
		blob, err := s.Wrap(ctx, ref, []byte("0123456789abcdef0123456789abcdef"))
		if err != nil || bytes.Contains(blob, []byte("0123456789abcdef")) {
			t.Fatalf("%s: wrap: %v", p, err)
		}
		if err := s.Delete(ctx, ref); err != nil {
			t.Fatalf("%s: delete: %v", p, err)
		}
	}
}

// Capabilities never prompt and agree with Detect's own rules.
func TestReadCapabilitiesIsConsistent(t *testing.T) {
	c := ReadCapabilities()
	o := Detect(c)
	if c.SecureEnclave && c.OwnerAuthCode == 0 && !o.MacPassword.Available {
		t.Fatalf("password usable but not offered: %+v", c)
	}
	if o.TouchID.Available && c.Biometry != BiometryTouchID {
		t.Fatalf("Touch ID offered on %+v", c)
	}
}

// The native side reports categories, never LAError's raw negative numbers
// (an earlier version had biometryDisconnected as 14; it is -13).
func TestCapabilityCodesAreCategories(t *testing.T) {
	c := ReadCapabilities()
	for _, v := range []int32{c.BiometricsCode, c.OwnerAuthCode} {
		if v < 0 || v > laPasscodeNotSet {
			t.Fatalf("code %d is not a category", v)
		}
	}
	if c.Biometry < BiometryNone || c.Biometry > BiometryUnknown {
		t.Fatalf("biometry %d", c.Biometry)
	}
}
