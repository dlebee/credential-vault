//go:build manual

package sealer

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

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
