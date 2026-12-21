package sealer

import "fmt"

// Policy says what the Secure Enclave demands before it uses a key.
type Policy string

const (
	// PolicyTouchID is a fresh enrolled fingerprint (biometryCurrentSet).
	// It is the zero value's meaning too: a key file without a policy is
	// a Touch ID key.
	PolicyTouchID Policy = "touchid"
	// PolicyTouchIDOrPassword is a fresh enrolled fingerprint, or the Mac
	// login password when the person clicks "Use Password…". The password
	// path works on a Mac without Touch ID. A fingerprint change still
	// invalidates the biometric half only through the enclave's rules, so
	// recovery stays the repair path.
	PolicyTouchIDOrPassword Policy = "touchid-or-password"
	// PolicyPassword is the Mac login password only.
	PolicyPassword Policy = "password"
)

// native returns the number sealer.swift uses for p (keep in sync).
func (p Policy) native() (int32, error) {
	switch p {
	case "", PolicyTouchID:
		return 0, nil
	case PolicyTouchIDOrPassword:
		return 1, nil
	case PolicyPassword:
		return 2, nil
	}
	return 0, fmt.Errorf("sealer: unknown key policy %q", string(p))
}

// AllowsPassword reports whether the prompt must offer the Mac password.
func (p Policy) AllowsPassword() bool {
	return p == PolicyTouchIDOrPassword || p == PolicyPassword
}

func (p Policy) valid() bool { _, err := p.native(); return err == nil }
