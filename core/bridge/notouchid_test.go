package bridge

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/vaults"
)

// Only "no Touch ID on this Mac" gets the Touch ID-unavailable wording. A
// cancelled prompt stays "not approved", and an enclave or other OS error
// keeps its own wording and detail.
func TestNoTouchIDIsNotRelabelled(t *testing.T) {
	noBio := fmt.Errorf("vaults: setup: create sign-in key: %w (create: No identities are enrolled.)", sealer.ErrNoBiometry)
	if got := userError(mapUserErr(noBio)); got != NoTouchIDMessage {
		t.Fatalf("no Touch ID: %q", got)
	}
	if strings.Contains(NoTouchIDMessage, "-25") || strings.Contains(NoTouchIDMessage, "Domain=") {
		t.Fatal("the message carries an OS code")
	}

	cancel := fmt.Errorf("vaults: unlock dev: %w (Canceled by user.)", sealer.ErrNotApproved)
	if got := userError(mapUserErr(cancel)); got != "Not approved. Nothing was changed." {
		t.Fatalf("cancel: %q", got)
	}
	if got := userError(mapUserErr(fmt.Errorf("x: %w", vaults.ErrNotApproved))); got != "Not approved. Nothing was changed." {
		t.Fatalf("vaults not approved: %q", got)
	}

	enclave := fmt.Errorf("vaults: setup: create sign-in key: %w: create: no Secure Enclave", sealer.ErrEnclave)
	got := userError(mapUserErr(enclave))
	if got == NoTouchIDMessage || !strings.Contains(got, "Secure Enclave on this Mac reported an error") || !strings.Contains(got, "no Secure Enclave") {
		t.Fatalf("enclave: %q", got)
	}
	// An enclave error whose OS text happens to say "cancelled" is still
	// an enclave error, not a refused Touch ID.
	if got := userError(mapUserErr(fmt.Errorf("%w: unwrap: operation cancelled by the system", sealer.ErrEnclave))); got == "Not approved. Nothing was changed." {
		t.Fatal("enclave error relabelled as not approved")
	}

	if got := userError(mapUserErr(fmt.Errorf("vaults: %w", sealer.ErrKeyInvalidated))); !strings.Contains(got, "fingerprints changed") {
		t.Fatalf("invalidated: %q", got)
	}
	if got := userError(errors.New("vaults: something else")); got == NoTouchIDMessage {
		t.Fatal("an unrelated error became no Touch ID")
	}
}

// The page matches NoTouchIDMessage exactly before its fingerprint rule,
// so the two copies must stay the same.
func TestNoTouchIDMessageMatchesThePage(t *testing.T) {
	js, err := os.ReadFile("../../ui/src/errors.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), "export const NO_TOUCH_ID_ERROR = \""+NoTouchIDMessage+"\";") {
		t.Fatal("ui/src/errors.js NO_TOUCH_ID_ERROR differs from NoTouchIDMessage")
	}
}
