//go:build fakes

package sealer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	port "github.com/dlebee/credential-vault/core/ports/sealer"
)

type recorder struct {
	mu       sync.Mutex
	decision port.Decision
	err      error
	calls    []port.Request
}

func (r *recorder) Approve(ctx context.Context, req port.Request) (port.Result, error) {
	if err := ctx.Err(); err != nil {
		return port.Result{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, req)
	if r.err != nil {
		return port.Result{}, r.err
	}
	return port.Result{Decision: r.decision}, nil
}

func (r *recorder) set(d port.Decision) {
	r.mu.Lock()
	r.decision = d
	r.err = nil
	r.mu.Unlock()
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func (r *recorder) last() port.Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.calls) == 0 {
		return port.Request{}
	}
	return r.calls[len(r.calls)-1]
}

type allow struct{}

func (allow) Approve(context.Context, port.Request) (port.Result, error) {
	return port.Result{Decision: port.Approved}, nil
}

type gate struct {
	entered  chan struct{}
	release  chan struct{}
	decision port.Decision
	once     sync.Once
}

func (g *gate) Approve(ctx context.Context, _ port.Request) (port.Result, error) {
	g.once.Do(func() { close(g.entered) })
	select {
	case <-g.release:
		return port.Result{Decision: g.decision}, nil
	case <-ctx.Done():
		return port.Result{}, ctx.Err()
	}
}

func mustKey(t *testing.T, e *Enclave, label string) port.KeyRef {
	t.Helper()
	ref, err := e.CreateKey(context.Background(), label)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return ref
}

func mustWrap(t *testing.T, e *Enclave, ref port.KeyRef, plain []byte) []byte {
	t.Helper()
	blob, err := e.Wrap(context.Background(), ref, plain)
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	return blob
}

func TestWrapUnwrapRoundTrip(t *testing.T) {
	cases := []struct {
		label  string
		plain  []byte
		reason string
	}{
		{label: "prod", plain: []byte("disk-key"), reason: "unlock prod"},
		{label: "my vault", plain: nil, reason: "empty secret"},
		{label: "bin", plain: []byte{0, 1, 2, 255, 0}, reason: "binary"},
		{label: "block", plain: bytes.Repeat([]byte("k"), 3000), reason: "long"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			rec := &recorder{decision: port.Cancelled}
			enc := New(rec)
			ctx := context.Background()
			ref := mustKey(t, enc, tc.label)
			if ref.Label != tc.label || ref.ID == "" {
				t.Fatalf("ref %+v", ref)
			}
			blob := mustWrap(t, enc, ref, tc.plain)
			if rec.count() != 0 {
				t.Fatalf("wrap prompted %d times", rec.count())
			}
			if len(tc.plain) >= 8 && bytes.Contains(blob, tc.plain) {
				t.Fatal("plaintext bytes sit in the wrapped blob")
			}
			again := mustWrap(t, enc, ref, tc.plain)
			if bytes.Equal(blob, again) {
				t.Fatal("two wraps were identical")
			}

			got, err := enc.Unwrap(ctx, ref, blob, tc.reason)
			if !errors.Is(err, port.ErrNotApproved) {
				t.Fatalf("cancelled approver: %v", err)
			}
			if got != nil {
				t.Fatal("plaintext returned without approval")
			}

			rec.set(port.Approved)
			got, err = enc.Unwrap(ctx, ref, blob, tc.reason)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tc.plain) {
				t.Fatalf("got %x", got)
			}
			got, err = enc.Unwrap(ctx, ref, again, tc.reason)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tc.plain) {
				t.Fatalf("second blob got %x", got)
			}
			if rec.count() != 3 {
				t.Fatalf("approvals = %d, want 3 fresh calls", rec.count())
			}
			last := rec.last()
			if last.Vault != tc.label || last.Reason != tc.reason {
				t.Fatalf("prompt %+v", last)
			}
			if !bytes.HasPrefix(blob, frameMagic) {
				t.Fatalf("prefix %q", blob[:4])
			}
			if len(blob) != headerSize()+tagSize+len(tc.plain) {
				t.Fatalf("len %d", len(blob))
			}
		})
	}
}

func TestUnwrapRefused(t *testing.T) {
	cases := []struct {
		name     string
		decision port.Decision
	}{
		{name: "cancelled", decision: port.Cancelled},
		{name: "timed out", decision: port.TimedOut},
		{name: "empty", decision: ""},
		{name: "other", decision: port.Decision("no")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recorder{decision: tc.decision}
			enc := New(rec)
			ref := mustKey(t, enc, "prod")
			blob := mustWrap(t, enc, ref, []byte("secret"))
			got, err := enc.Unwrap(context.Background(), ref, blob, "open")
			if !errors.Is(err, port.ErrNotApproved) {
				t.Fatalf("got %v", err)
			}
			if got != nil {
				t.Fatalf("plaintext %q", got)
			}
			if rec.count() != 1 {
				t.Fatalf("approvals %d", rec.count())
			}
			if rec.last().Vault != "prod" || rec.last().Reason != "open" {
				t.Fatalf("prompt %+v", rec.last())
			}
		})
	}
}

func TestApproverError(t *testing.T) {
	boom := errors.New("sensor unavailable")
	rec := &recorder{decision: port.Approved, err: boom}
	enc := New(rec)
	ref := mustKey(t, enc, "prod")
	blob := mustWrap(t, enc, ref, []byte("secret"))
	got, err := enc.Unwrap(context.Background(), ref, blob, "open")
	if !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	if errors.Is(err, port.ErrNotApproved) || got != nil {
		t.Fatalf("got %v %q", err, got)
	}
}

func TestEnrollmentChange(t *testing.T) {
	rec := &recorder{decision: port.Approved}
	enc := New(rec)
	ctx := context.Background()
	old := mustKey(t, enc, "prod")
	blob := mustWrap(t, enc, old, []byte("disk-key"))
	if _, err := enc.Unwrap(ctx, old, blob, "before"); err != nil {
		t.Fatal(err)
	}
	before := rec.count()
	enc.SimulateEnrollmentChange()

	cases := []struct {
		name string
		fn   func() error
	}{
		{name: "wrap", fn: func() error {
			_, err := enc.Wrap(ctx, old, []byte("x"))
			return err
		}},
		{name: "unwrap", fn: func() error {
			_, err := enc.Unwrap(ctx, old, blob, "after")
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn()
			if !errors.Is(err, port.ErrKeyInvalidated) {
				t.Fatalf("got %v", err)
			}
		})
	}
	if rec.count() != before {
		t.Fatalf("invalidated unwrap prompted, approvals %d to %d", before, rec.count())
	}

	neu := mustKey(t, enc, "prod")
	blob2 := mustWrap(t, enc, neu, []byte("new-disk-key"))
	got, err := enc.Unwrap(ctx, neu, blob2, "new")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("new-disk-key")) {
		t.Fatalf("got %q", got)
	}
	if _, err := enc.Unwrap(ctx, old, blob, "still old"); !errors.Is(err, port.ErrKeyInvalidated) {
		t.Fatalf("old key: %v", err)
	}
	if err := enc.Delete(ctx, old); err != nil {
		t.Fatal(err)
	}
	if _, err := enc.Unwrap(ctx, old, blob, "deleted"); !errors.Is(err, port.ErrUnknownKey) {
		t.Fatalf("deleted: %v", err)
	}
}

func TestTamperedCiphertext(t *testing.T) {
	rec := &recorder{decision: port.Approved}
	enc := New(rec)
	ref := mustKey(t, enc, "prod")
	other := mustKey(t, enc, "dev")
	plain := []byte("sealed-secret")
	blob := mustWrap(t, enc, ref, plain)
	callsBefore := rec.count()

	structural := []struct {
		name string
		blob []byte
	}{
		{name: "nil", blob: nil},
		{name: "empty", blob: []byte{}},
		{name: "short magic", blob: []byte("CVS")},
		{name: "magic only", blob: []byte("CVS1")},
		{name: "short of minimum", blob: bytes.Repeat([]byte{0x04}, headerSize()+tagSize-1)},
		{name: "bad point prefix", blob: func() []byte {
			b := bytes.Clone(blob)
			b[len(frameMagic)] = 0x00
			return b
		}()},
		{name: "bad magic", blob: func() []byte {
			b := bytes.Clone(blob)
			b[0] ^= 0x01
			return b
		}()},
	}
	for _, tc := range structural {
		t.Run(tc.name, func(t *testing.T) {
			got, err := enc.Unwrap(context.Background(), ref, tc.blob, "tamper")
			if !errors.Is(err, errRejected) {
				t.Fatalf("got %v", err)
			}
			if got != nil {
				t.Fatalf("plaintext %q", got)
			}
		})
	}
	if rec.count() != callsBefore {
		t.Fatalf("structural rejects prompted, approvals %d to %d", callsBefore, rec.count())
	}

	authenticated := []struct {
		name string
		blob []byte
	}{
		{name: "ciphertext bit", blob: func() []byte {
			b := bytes.Clone(blob)
			b[len(b)-1] ^= 0x01
			return b
		}()},
		{name: "nonce bit", blob: func() []byte {
			b := bytes.Clone(blob)
			b[len(frameMagic)+ephSize] ^= 0x01
			return b
		}()},
		{name: "trailing byte", blob: append(bytes.Clone(blob), 0x01)},
		{name: "truncated tag", blob: func() []byte {
			b := bytes.Clone(blob)
			return b[:len(b)-1]
		}()},
	}
	for _, tc := range authenticated {
		t.Run(tc.name, func(t *testing.T) {
			before := rec.count()
			got, err := enc.Unwrap(context.Background(), ref, tc.blob, "tamper")
			if !errors.Is(err, errRejected) {
				t.Fatalf("got %v", err)
			}
			if got != nil {
				t.Fatalf("plaintext %q", got)
			}
			if rec.count() != before+1 {
				t.Fatalf("approvals %d to %d", before, rec.count())
			}
		})
	}

	got, err := enc.Unwrap(context.Background(), other, blob, "wrong key")
	if !errors.Is(err, errRejected) || got != nil {
		t.Fatalf("wrong key: %v %q", err, got)
	}
	got, err = enc.Unwrap(context.Background(), ref, blob, "intact")
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("original blob: %v %q", err, got)
	}
}

func TestUnknownKey(t *testing.T) {
	enc := New(allow{})
	ctx := context.Background()
	ref := mustKey(t, enc, "prod")
	blob := mustWrap(t, enc, ref, []byte("s"))
	cases := []struct {
		name string
		key  port.KeyRef
	}{
		{name: "zero", key: port.KeyRef{}},
		{name: "bad id", key: port.KeyRef{ID: "nope", Label: "prod"}},
		{name: "label mismatch", key: port.KeyRef{ID: ref.ID, Label: "other"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := enc.Wrap(ctx, tc.key, []byte("s")); !errors.Is(err, port.ErrUnknownKey) {
				t.Fatalf("wrap: %v", err)
			}
			if _, err := enc.Unwrap(ctx, tc.key, blob, "r"); !errors.Is(err, port.ErrUnknownKey) {
				t.Fatalf("unwrap: %v", err)
			}
			if err := enc.Delete(ctx, tc.key); !errors.Is(err, port.ErrUnknownKey) {
				t.Fatalf("delete: %v", err)
			}
		})
	}
}

func TestDelete(t *testing.T) {
	enc := New(allow{})
	ctx := context.Background()
	ref := mustKey(t, enc, "prod")
	blob := mustWrap(t, enc, ref, []byte("s"))
	if err := enc.Delete(ctx, ref); err != nil {
		t.Fatal(err)
	}
	ops := []struct {
		name string
		fn   func() error
	}{
		{name: "wrap", fn: func() error { _, err := enc.Wrap(ctx, ref, []byte("s")); return err }},
		{name: "unwrap", fn: func() error { _, err := enc.Unwrap(ctx, ref, blob, "r"); return err }},
		{name: "delete", fn: func() error { return enc.Delete(ctx, ref) }},
	}
	for _, tc := range ops {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.fn(); !errors.Is(err, port.ErrUnknownKey) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestContextDone(t *testing.T) {
	enc := New(allow{})
	live := context.Background()
	ref := mustKey(t, enc, "prod")
	blob := mustWrap(t, enc, ref, []byte("s"))

	cases := []struct {
		name string
		ctx  func() context.Context
		want error
	}{
		{name: "canceled", want: context.Canceled, ctx: func() context.Context {
			c, cancel := context.WithCancel(context.Background())
			cancel()
			return c
		}},
		{name: "deadline", want: context.DeadlineExceeded, ctx: func() context.Context {
			c, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Millisecond))
			t.Cleanup(cancel)
			return c
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := tc.ctx()
			ops := []struct {
				name string
				fn   func() error
			}{
				{name: "create", fn: func() error { _, err := enc.CreateKey(ctx, "other"); return err }},
				{name: "wrap", fn: func() error { _, err := enc.Wrap(ctx, ref, []byte("s")); return err }},
				{name: "unwrap", fn: func() error { _, err := enc.Unwrap(ctx, ref, blob, "r"); return err }},
				{name: "delete", fn: func() error { return enc.Delete(ctx, ref) }},
			}
			for _, op := range ops {
				t.Run(op.name, func(t *testing.T) {
					err := op.fn()
					if !errors.Is(err, tc.want) {
						t.Fatalf("got %v", err)
					}
				})
			}
		})
	}
	if _, err := enc.Unwrap(live, ref, blob, "still"); err != nil {
		t.Fatal(err)
	}
}

func TestNilInputs(t *testing.T) {
	var enc *Enclave
	if _, err := enc.CreateKey(context.Background(), "v"); err == nil {
		t.Fatal("nil create")
	}
	if _, err := enc.Wrap(context.Background(), port.KeyRef{}, nil); err == nil {
		t.Fatal("nil wrap")
	}
	if _, err := enc.Unwrap(context.Background(), port.KeyRef{}, nil, "r"); err == nil {
		t.Fatal("nil unwrap")
	}
	if err := enc.Delete(context.Background(), port.KeyRef{}); err == nil {
		t.Fatal("nil delete")
	}
	enc.SimulateEnrollmentChange()

	enc = New(nil)
	ref := mustKey(t, enc, "prod")
	blob := mustWrap(t, enc, ref, []byte("s"))
	if _, err := enc.Unwrap(context.Background(), ref, blob, "r"); err == nil {
		t.Fatal("nil approver")
	}
	if _, err := enc.CreateKey(nil, "v"); err == nil {
		t.Fatal("nil context")
	}
	if _, err := New(allow{}).CreateKey(context.Background(), ""); err == nil {
		t.Fatal("empty label")
	}
}

func TestPrivateKeyStaysInside(t *testing.T) {
	enc := New(allow{})
	ref := mustKey(t, enc, "prod")
	plain := []byte("secret-material")
	blob := mustWrap(t, enc, ref, plain)
	enc.mu.Lock()
	priv := bytes.Clone(enc.keys[ref.ID].priv.Bytes())
	enc.mu.Unlock()
	if len(priv) == 0 {
		t.Fatal("missing private key")
	}
	if bytes.Contains(blob, priv) || bytes.Contains([]byte(ref.ID), priv) || bytes.Contains([]byte(ref.Label), priv) {
		t.Fatal("private key bytes left the enclave")
	}
	if bytes.Contains(blob, plain) {
		t.Fatal("plaintext left in the blob")
	}
}

func TestWrapDuringApproval(t *testing.T) {
	g := &gate{
		entered:  make(chan struct{}),
		release:  make(chan struct{}),
		decision: port.Approved,
	}
	enc := New(g)
	ctx := context.Background()
	ref := mustKey(t, enc, "prod")
	plain := []byte("secret")
	blob := mustWrap(t, enc, ref, plain)

	unwrapped := make(chan error, 1)
	go func() {
		got, err := enc.Unwrap(ctx, ref, blob, "open")
		if err != nil {
			unwrapped <- err
			return
		}
		if !bytes.Equal(got, plain) {
			unwrapped <- fmt.Errorf("got %q", got)
			return
		}
		unwrapped <- nil
	}()
	<-g.entered

	wrapped := make(chan error, 1)
	go func() {
		_, err := enc.Wrap(ctx, ref, plain)
		wrapped <- err
	}()
	select {
	case err := <-wrapped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("Wrap blocked while Unwrap waited for approval")
	}
	close(g.release)
	if err := <-unwrapped; err != nil {
		t.Fatal(err)
	}
}

func TestInvalidateDuringApproval(t *testing.T) {
	cases := []struct {
		name string
		want error
		act  func(e *Enclave, ref port.KeyRef)
	}{
		{name: "delete", want: port.ErrUnknownKey, act: func(e *Enclave, ref port.KeyRef) {
			if err := e.Delete(context.Background(), ref); err != nil {
				t.Errorf("delete: %v", err)
			}
		}},
		{name: "enrolment", want: port.ErrKeyInvalidated, act: func(e *Enclave, _ port.KeyRef) {
			e.SimulateEnrollmentChange()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := &gate{
				entered:  make(chan struct{}),
				release:  make(chan struct{}),
				decision: port.Approved,
			}
			enc := New(g)
			ref := mustKey(t, enc, "prod")
			blob := mustWrap(t, enc, ref, []byte("secret"))
			errc := make(chan error, 1)
			go func() {
				_, err := enc.Unwrap(context.Background(), ref, blob, "open")
				errc <- err
			}()
			<-g.entered
			tc.act(enc, ref)
			close(g.release)
			if err := <-errc; !errors.Is(err, tc.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestConcurrentUse(t *testing.T) {
	enc := New(allow{})
	ctx := context.Background()
	const n = 16
	var wg sync.WaitGroup
	wg.Add(n)
	errc := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			label := fmt.Sprintf("vault-%d", i)
			secret := []byte(fmt.Sprintf("secret-%d", i))
			ref, err := enc.CreateKey(ctx, label)
			if err != nil {
				errc <- err
				return
			}
			for k := 0; k < 8; k++ {
				blob, err := enc.Wrap(ctx, ref, secret)
				if err != nil {
					errc <- err
					return
				}
				got, err := enc.Unwrap(ctx, ref, blob, "concurrent")
				if err != nil {
					errc <- err
					return
				}
				if !bytes.Equal(got, secret) {
					errc <- fmt.Errorf("key %d: plaintext mismatch", i)
					return
				}
			}
			if err := enc.Delete(ctx, ref); err != nil {
				errc <- err
				return
			}
			if _, err := enc.Unwrap(ctx, ref, []byte("CVS1"), "gone"); !errors.Is(err, port.ErrUnknownKey) {
				errc <- fmt.Errorf("key %d after delete: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		t.Error(err)
	}
}

func TestConcurrentSameKey(t *testing.T) {
	enc := New(allow{})
	ctx := context.Background()
	ref := mustKey(t, enc, "shared")
	secret := []byte("shared-secret")
	blob := mustWrap(t, enc, ref, secret)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := enc.Unwrap(ctx, ref, blob, "shared")
			if err != nil || !bytes.Equal(got, secret) {
				t.Errorf("unwrap: %v %q", err, got)
			}
			if _, err := enc.Wrap(ctx, ref, secret); err != nil {
				t.Errorf("wrap: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestConcurrentEnrollmentChange(t *testing.T) {
	enc := New(allow{})
	ctx := context.Background()
	ref := mustKey(t, enc, "prod")
	secret := []byte("secret")
	blob := mustWrap(t, enc, ref, secret)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			_, _ = enc.Unwrap(ctx, ref, blob, "race")
			_, _ = enc.Wrap(ctx, ref, secret)
		}
	}()
	go func() {
		defer wg.Done()
		enc.SimulateEnrollmentChange()
	}()
	wg.Wait()
	if _, err := enc.Unwrap(ctx, ref, blob, "after"); !errors.Is(err, port.ErrKeyInvalidated) {
		t.Fatalf("unwrap: %v", err)
	}
	if _, err := enc.Wrap(ctx, ref, secret); !errors.Is(err, port.ErrKeyInvalidated) {
		t.Fatalf("wrap: %v", err)
	}
	neu := mustKey(t, enc, "prod")
	fresh := mustWrap(t, enc, neu, secret)
	got, err := enc.Unwrap(ctx, neu, fresh, "new")
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("new key: %v %q", err, got)
	}
}
