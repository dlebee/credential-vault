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
	for p, want := range map[Policy]int32{"": 0, PolicyTouchID: 0, PolicyPassword: 1} {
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
	if !PolicyPassword.AllowsPassword() {
		t.Fatal("password key hides the password button")
	}
}

func TestCreateKeyWithPolicyReachesNative(t *testing.T) {
	var got []Policy
	n := &policyRecorder{fakeNative: newFake(), got: &got}
	s := newWith(nopApprover{}, n)
	ctx := context.Background()
	for _, p := range []Policy{PolicyTouchID, PolicyPassword} {
		if _, err := s.CreateKeyWithPolicy(ctx, "prod", p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateKey(ctx, "prod"); err != nil {
		t.Fatal(err)
	}
	want := []Policy{PolicyTouchID, PolicyPassword, PolicyTouchID}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("native saw %v, want %v", got, want)
	}
	if _, err := s.CreateKeyWithPolicy(ctx, "prod", "bogus"); err == nil || len(got) != 3 {
		t.Fatalf("bogus policy reached native: %v %v", err, got)
	}
}

type policyRecorder struct {
	*fakeNative
	got *[]Policy
}

func (r *policyRecorder) create(id, label string, p Policy) ([]byte, error) {
	*r.got = append(*r.got, p)
	return r.fakeNative.create(id, label, p)
}

func TestKeyFilePolicyRoundTripAndOldFiles(t *testing.T) {
	t.Setenv("CV_HOME", t.TempDir())
	pub := make([]byte, wrapPubLen)
	for _, p := range []Policy{PolicyTouchID, PolicyPassword} {
		id := map[Policy]string{PolicyTouchID: "aa01", PolicyPassword: "aa03"}[p]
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
	if _, _, _, err := readKeyRecord("aa03", "prod"); !errors.Is(err, errUnsupportedPolicy) {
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

func TestUnsupportedPolicyIsRefusedButTheKeyCanBeDeleted(t *testing.T) {
	t.Setenv("CV_HOME", t.TempDir())
	pub := make([]byte, wrapPubLen)
	if err := writeKeyFile("bb01", "prod", PolicyPassword, []byte("h"), pub); err != nil {
		t.Fatal(err)
	}
	path, _ := keyPath("bb01")
	body, _ := os.ReadFile(path)
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	m["policy"] = "from-the-future"
	body, _ = json.Marshal(m)
	_ = os.WriteFile(path, body, 0o600)

	if _, _, _, err := readKeyRecord("bb01", "prod"); !errors.Is(err, errUnsupportedPolicy) {
		t.Fatalf("want errUnsupportedPolicy, got %v", err)
	}
	// Not "unknown key": the person must be told to update, not that the key vanished.
	if _, _, err := readKeyFile("bb01", "prod"); errors.Is(err, errUnknownFile) {
		t.Fatal("future policy reported as unknown key")
	}
	if err := removeKeyFile("bb01", "prod"); err != nil {
		t.Fatalf("delete of an unsupported key: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("key file still there")
	}
}

func TestEmptyPolicyIsStoredAsTouchID(t *testing.T) {
	var got []Policy
	s := newWith(nopApprover{}, &policyRecorder{fakeNative: newFake(), got: &got})
	if _, err := s.CreateKeyWithPolicy(context.Background(), "prod", ""); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != PolicyTouchID {
		t.Fatalf("native saw %q", got)
	}
}

func TestDetectEdgeCases(t *testing.T) {
	// A sensor that is disconnected (lid closed) is still offered.
	o := Detect(Capabilities{true, BiometryTouchID, laBiometryDisconnected, 0})
	if !o.TouchID.Available || o.TouchID.Reason == "" || !o.MacPassword.Available {
		t.Fatalf("%+v", o)
	}
	// An unknown reason from the system never offers the password as usable.
	o = Detect(Capabilities{true, BiometryTouchID, 0, laOther})
	if o.MacPassword.Available || o.MacPassword.Reason == "" {
		t.Fatalf("%+v", o)
	}
	// A reason is never empty when a method is greyed out.
	for _, c := range []Capabilities{{}, {SecureEnclave: true}, {true, BiometryUnknown, laOther, laOther}} {
		o := Detect(c)
		for name, of := range map[string]Offer{"touch": o.TouchID, "pass": o.MacPassword} {
			if !of.Available && of.Reason == "" {
				t.Errorf("%+v %s: greyed out with no reason", c, name)
			}
		}
	}
}
