package sealer

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	port "github.com/dlebee/credential-vault/core/ports/sealer"
)

func TestPolicyNumbersMatchSwift(t *testing.T) {
	for p, want := range map[Policy]int32{"": 0, PolicyTouchID: 0, PolicyTouchIDOrPassword: 1, PolicyPassword: 2} {
		got, err := p.native()
		if err != nil || got != want {
			t.Fatalf("%q -> %d, %v; want %d", p, got, err, want)
		}
	}
	if _, err := Policy("fingerprint-ish").native(); err == nil {
		t.Fatal("unknown policy accepted")
	}
}

func TestOnlyPasswordPoliciesAllowThePassword(t *testing.T) {
	if PolicyTouchID.AllowsPassword() || Policy("").AllowsPassword() {
		t.Fatal("touch id key shows the password button")
	}
	if !PolicyTouchIDOrPassword.AllowsPassword() || !PolicyPassword.AllowsPassword() {
		t.Fatal("password key hides the password button")
	}
}

func TestCreateKeyWithPolicyReachesNative(t *testing.T) {
	var got []Policy
	n := &policyRecorder{fakeNative: newFake(), got: &got}
	s := newWith(nopApprover{}, n)
	ctx := context.Background()
	for _, p := range []Policy{PolicyTouchID, PolicyTouchIDOrPassword, PolicyPassword} {
		if _, err := s.CreateKeyWithPolicy(ctx, "prod", p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateKey(ctx, "prod"); err != nil {
		t.Fatal(err)
	}
	want := []Policy{PolicyTouchID, PolicyTouchIDOrPassword, PolicyPassword, PolicyTouchID}
	if len(got) != 4 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] || got[3] != want[3] {
		t.Fatalf("native saw %v, want %v", got, want)
	}
	if _, err := s.CreateKeyWithPolicy(ctx, "prod", "bogus"); err == nil || len(got) != 4 {
		t.Fatalf("bogus policy reached native: %v %v", err, got)
	}
}

type policyRecorder struct {
	*fakeNative
	got *[]Policy
}

func (r *policyRecorder) create(id, label string, p Policy) error {
	*r.got = append(*r.got, p)
	return r.fakeNative.create(id, label, p)
}

func TestKeyFilePolicyRoundTripAndOldFiles(t *testing.T) {
	t.Setenv("CV_HOME", t.TempDir())
	pub := make([]byte, wrapPubLen)
	for _, p := range []Policy{PolicyTouchID, PolicyTouchIDOrPassword, PolicyPassword} {
		id := map[Policy]string{PolicyTouchID: "aa01", PolicyTouchIDOrPassword: "aa02", PolicyPassword: "aa03"}[p]
		if err := writeKeyFile(id, "prod", p, []byte("h"), pub); err != nil {
			t.Fatal(err)
		}
		_, _, got, err := readKeyRecord(id, "prod")
		if err != nil || got != p {
			t.Fatalf("%s: got %q, %v", p, got, err)
		}
	}
	// A Touch ID key is written exactly as before policies existed: no
	// "policy" field, so an older build still reads it.
	path, _ := keyPath("aa01")
	body, _ := os.ReadFile(path)
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	if _, has := raw["policy"]; has {
		t.Fatalf("touch id key file has a policy field: %s", body)
	}
	// A file from before policies reads as a Touch ID key.
	_, _, got, err := readKeyRecord("aa01", "prod")
	if err != nil || got != PolicyTouchID {
		t.Fatalf("old file: %q, %v", got, err)
	}
	// A policy this build does not know is refused, not treated as Touch ID.
	path3, _ := keyPath("aa03")
	b3, _ := os.ReadFile(path3)
	var m map[string]any
	_ = json.Unmarshal(b3, &m)
	m["policy"] = "from-the-future"
	b3, _ = json.Marshal(m)
	_ = os.WriteFile(path3, b3, 0o600)
	if _, _, _, err := readKeyRecord("aa03", "prod"); !errors.Is(err, errUnknownFile) {
		t.Fatalf("future policy: %v", err)
	}
	_ = port.ErrUnknownKey
}

func TestDetectTable(t *testing.T) {
	cases := []struct {
		name        string
		c           Capabilities
		touch, pass bool
		touchWhy    string
	}{
		{"touch id and a finger", Capabilities{true, BiometryTouchID, 0, 0}, true, true, ""},
		{"touch id, lid closed", Capabilities{true, BiometryTouchID, laBiometryNotAvailable, 0}, true, true, "lid"},
		{"touch id, no finger", Capabilities{true, BiometryTouchID, laBiometryNotEnrolled, 0}, true, true, "fingerprint"},
		{"touch id, locked out", Capabilities{true, BiometryTouchID, laBiometryLockout, 0}, true, true, "locked"},
		{"no touch id (Mac mini)", Capabilities{true, BiometryNone, laBiometryNotAvailable, 0}, false, true, "no Touch ID"},
		{"face id is not touch id", Capabilities{true, BiometryFaceID, 0, 0}, false, true, "no Touch ID"},
		{"no login password", Capabilities{true, BiometryTouchID, 0, laPasscodeNotSet}, true, false, ""},
		{"no secure enclave", Capabilities{false, BiometryNone, 0, 0}, false, false, "Secure Enclave"},
	}
	for _, c := range cases {
		o := Detect(c.c)
		if o.TouchID.Available != c.touch || o.MacPassword.Available != c.pass {
			t.Errorf("%s: touch=%v pass=%v, want %v %v", c.name, o.TouchID.Available, o.MacPassword.Available, c.touch, c.pass)
		}
		if c.touchWhy != "" && !contains(o.TouchID.Reason+o.MacPassword.Reason, c.touchWhy) {
			t.Errorf("%s: reason %q lacks %q", c.name, o.TouchID.Reason, c.touchWhy)
		}
		if !o.MacPassword.Available && o.MacPassword.Reason == "" {
			t.Errorf("%s: greyed out without a reason", c.name)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
