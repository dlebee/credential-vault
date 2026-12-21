package sealer

import "fmt"

// Policy says what the Secure Enclave demands before it uses a key.
type Policy string

const (
	// PolicyTouchID is a fresh enrolled fingerprint (biometryCurrentSet).
	// It is the zero value's meaning too: a key file without a policy is
	// a Touch ID key.
	PolicyTouchID Policy = "touchid"
	// PolicyPassword is the Mac login password only. It is its own key,
	// separate from the Touch ID key: each unlock method wraps the global
	// master key with its own enclave key, so removing a method removes its
	// key. There is deliberately no "Touch ID or password" key: it cannot
	// drop one way in without being replaced, and what a fingerprint change
	// does to it is untested.
	PolicyPassword Policy = "password"
)

// native returns the number sealer.swift uses for p (keep in sync).
func (p Policy) native() (int32, error) {
	switch p {
	case "", PolicyTouchID:
		return 0, nil
	case PolicyPassword:
		return 1, nil
	}
	return 0, fmt.Errorf("sealer: unknown key policy %q", string(p))
}

// AllowsPassword reports whether the prompt must offer the Mac password.
func (p Policy) AllowsPassword() bool {
	return p == PolicyPassword
}

func (p Policy) valid() bool { _, err := p.native(); return err == nil }
