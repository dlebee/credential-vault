//go:build manual

package sealer

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	natbio "github.com/dlebee/credential-vault/apps/macos/native/biometric"
)

// These tests create a real Secure Enclave key and show Touch ID.
// The owner runs them (no keychain entitlement; ad hoc is enough):
//
//	make -C apps/macos/native sealer
//	go test -tags manual -count=1 -timeout 3m ./apps/macos/native/sealer -run Manual
//
// They write key files under a temporary CV_HOME, not the live ~/.cv.
// They are not run by the automated suite.

func TestManualCreateWrapUnwrapDelete(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CV_HOME", root)

	s := New(natbio.New())
	ctx := context.Background()
	ref, err := s.CreateKey(ctx, "lab-test-sealer")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Delete(context.Background(), ref) }()

	path := filepath.Join(root, "sealer", ref.ID)
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %o", info.Mode().Perm())
	}

	secret := []byte("lab-test-secret-bytes-32-chars!!")
	blob, err := s.Wrap(ctx, ref, secret)
	if err != nil {
		t.Fatal(err)
	}

	got, err := s.Unwrap(ctx, ref, blob, "LAB TEST: please TOUCH to unwrap the test key")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("unwrapped bytes differ")
	}

	_, err = s.Unwrap(ctx, ref, blob, "LAB TEST: please CANCEL this unwrap")
	if err == nil {
		t.Fatal("cancel should not unwrap")
	}

	if err := s.Delete(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("key file still present: %v", err)
	}
}

// TestManualPasswordPolicies shows one system sheet for a password-only key.
// The owner runs it and answers the "LAB TEST" sheet. The sheet must offer "Use Password…" and accept the Mac password:
//
//	go test -tags manual -count=1 -timeout 5m ./apps/macos/native/sealer -run ManualPasswordPolicies
func TestManualPasswordPolicies(t *testing.T) {
	t.Setenv("CV_HOME", t.TempDir())
	s := New(natbio.New()).(*Sealer)
	ctx := context.Background()
	for _, p := range []Policy{PolicyPassword} {
		ref, err := s.CreateKeyWithPolicy(ctx, "lab-test-"+string(p), p)
		if err != nil {
			t.Fatal(err)
		}
		secret := []byte("lab-test-secret-bytes-32-chars!!")
		blob, err := s.Wrap(ctx, ref, secret)
		if err != nil {
			t.Fatal(err)
		}
		t0 := time.Now()
		got, err := s.Unwrap(ctx, ref, blob, "LAB TEST: please click Use Password and type your Mac password ("+string(p)+")")
		t.Logf("%s: first unwrap took %s, err=%v", p, time.Since(t0).Round(time.Millisecond), err)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if !bytes.Equal(got, secret) {
			t.Fatalf("%s: wrong plaintext", p)
		}
		t.Logf("%s: unwrap with the Mac password OK", p)
		// Second sheet: the owner cancels it; the key must refuse to unwrap.
		// The elapsed time tells a shown-and-answered sheet from a reused
		// approval: a reused one returns in milliseconds.
		t1 := time.Now()
		_, err = s.Unwrap(ctx, ref, blob, "LAB TEST: please CANCEL this sheet ("+string(p)+")")
		t.Logf("%s: second unwrap took %s, err=%v", p, time.Since(t1).Round(time.Millisecond), err)
		if err == nil {
			t.Errorf("%s: second unwrap succeeded; the sheet was approved or no sheet was needed", p)
		}
		if err := s.Delete(ctx, ref); err != nil {
			t.Fatal(err)
		}
	}
}
