package sealer

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	port "github.com/dlebee/credential-vault/core/ports/sealer"
)

type fakeNative struct {
	mu    sync.Mutex
	keys  map[string]fakeKey
	plain map[string][]byte
}

type fakeKey struct {
	label       string
	invalidated bool
	deleted     bool
}

func newFake() *fakeNative {
	return &fakeNative{keys: map[string]fakeKey{}, plain: map[string][]byte{}}
}

func (f *fakeNative) create(id, label string, _ Policy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[id] = fakeKey{label: label}
	return nil
}

func (f *fakeNative) wrap(id, label string, plaintext []byte) ([]byte, int32, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[id]
	if !ok || k.deleted || k.label != label {
		return nil, codeUnknownKey, "unknown key"
	}
	if k.invalidated {
		return nil, codeInvalidated, "invalidated"
	}
	blob := append([]byte("WRAP:"), plaintext...)
	f.plain[string(blob)] = append([]byte(nil), plaintext...)
	return blob, codeOK, ""
}

func (f *fakeNative) unwrap(ctx context.Context, id, label string, wrapped []byte, reason string) ([]byte, int32, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[id]
	if !ok || k.deleted || k.label != label {
		return nil, codeUnknownKey, "unknown key"
	}
	if k.invalidated {
		return nil, codeInvalidated, "invalidated"
	}
	if ctx.Err() != nil {
		return nil, codeWithdrawn, "withdrawn"
	}
	plain, ok := f.plain[string(wrapped)]
	if !ok {
		return nil, codeError, "bad blob"
	}
	return append([]byte(nil), plain...), codeOK, ""
}

func (f *fakeNative) delete(id, label string) (int32, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[id]
	if !ok || k.deleted || k.label != label {
		return codeUnknownKey, "unknown key"
	}
	k.deleted = true
	f.keys[id] = k
	return codeOK, ""
}

func (f *fakeNative) invalidateAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, k := range f.keys {
		k.invalidated = true
		f.keys[id] = k
	}
}

type nopApprover struct{}

func (nopApprover) Approve(context.Context, biometric.Request) (biometric.Result, error) {
	return biometric.Approved, nil
}

func TestCreateWrapUnwrapDelete(t *testing.T) {
	fake := newFake()
	s := newWith(nopApprover{}, fake)
	ctx := context.Background()
	ref, err := s.CreateKey(ctx, "credential-vault")
	if err != nil {
		t.Fatal(err)
	}
	if ref.Label != "credential-vault" || ref.ID == "" {
		t.Fatalf("ref %+v", ref)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	blob, err := s.Wrap(ctx, ref, secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Unwrap(ctx, ref, blob, "unlock prod")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("plain %q", got)
	}
	if err := s.Delete(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Wrap(ctx, ref, secret); !errors.Is(err, port.ErrUnknownKey) {
		t.Fatalf("wrap after delete: %v", err)
	}
}

func TestLabelMismatchIsUnknown(t *testing.T) {
	fake := newFake()
	s := newWith(nopApprover{}, fake)
	ctx := context.Background()
	ref, err := s.CreateKey(ctx, "credential-vault")
	if err != nil {
		t.Fatal(err)
	}
	wrong := port.KeyRef{ID: ref.ID, Label: "other"}
	if _, err := s.Wrap(ctx, wrong, []byte{1}); !errors.Is(err, port.ErrUnknownKey) {
		t.Fatalf("err %v", err)
	}
}

func TestInvalidatedWrapAndUnwrap(t *testing.T) {
	fake := newFake()
	s := newWith(nopApprover{}, fake)
	ctx := context.Background()
	ref, err := s.CreateKey(ctx, "credential-vault")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := s.Wrap(ctx, ref, []byte{0})
	if err != nil {
		t.Fatal(err)
	}
	fake.invalidateAll()
	if _, err := s.Wrap(ctx, ref, []byte{0}); !errors.Is(err, port.ErrKeyInvalidated) {
		t.Fatalf("wrap: %v", err)
	}
	if _, err := s.Unwrap(ctx, ref, blob, "unlock prod"); !errors.Is(err, port.ErrKeyInvalidated) {
		t.Fatalf("unwrap: %v", err)
	}
	if err := s.Delete(ctx, ref); err != nil {
		t.Fatal(err)
	}
}

func TestCreateRejectsEmptyLabel(t *testing.T) {
	s := newWith(nopApprover{}, newFake())
	if _, err := s.CreateKey(context.Background(), ""); err == nil {
		t.Fatal("expected error")
	}
}

func TestUnwrapRejectsBadReason(t *testing.T) {
	fake := newFake()
	s := newWith(nopApprover{}, fake)
	ctx := context.Background()
	ref, err := s.CreateKey(ctx, "credential-vault")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := s.Wrap(ctx, ref, []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Unwrap(ctx, ref, blob, ""); err == nil {
		t.Fatal("empty reason accepted")
	}
}

func TestNewReturnsSealer(t *testing.T) {
	var s port.Sealer = New(nopApprover{})
	if s == nil {
		t.Fatal("nil")
	}
}

func TestWipe(t *testing.T) {
	b := []byte{1, 2, 3}
	wipe(b)
	if !bytes.Equal(b, []byte{0, 0, 0}) {
		t.Fatalf("%v", b)
	}
}
