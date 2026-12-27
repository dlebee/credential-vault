//go:build fakes

package keys_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/windows/keys"
	"github.com/dlebee/credential-vault/apps/windows/keys/ctap"
	"github.com/dlebee/credential-vault/apps/windows/keys/simtest"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	port "github.com/dlebee/credential-vault/core/ports/fido2"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

const rp = "credential-vault.local"

func pin(p string) port.PINFunc {
	return func(context.Context, int) (string, error) { return p, nil }
}

// evil is a desktop another program has taken over.
type evil struct {
	keys.Desk
	get  func(keys.GetRequest, keys.GetResult) keys.GetResult
	seen []keys.GetResult
	why  []string
	// atOnce gives the secret with a new credential, as Windows 11 does now.
	atOnce bool
}

func (e *evil) Make(ctx context.Context, r keys.MakeRequest) (keys.MakeResult, error) {
	out, err := e.Desk.Make(ctx, r)
	if err != nil || !e.atOnce || r.Salt == nil {
		return out, err
	}
	id := out.AuthData[55 : 55+int(out.AuthData[53])<<8+int(out.AuthData[54])]
	g, err := e.Desk.Get(ctx, keys.GetRequest{Kind: r.Kind, RP: r.RP, ID: id, UV: true, Salt: r.Salt, ClientData: []byte("{}")})
	out.Secret = g.Secret
	return out, err
}

func (e *evil) Get(ctx context.Context, r keys.GetRequest) (keys.GetResult, error) {
	if r.Reason != "" {
		e.why = append(e.why, r.Reason)
	}
	if r.Reason == "no" {
		return keys.GetResult{}, keys.ErrCancelled
	}
	out, err := e.Desk.Get(ctx, r)
	if err != nil {
		return out, err
	}
	keep := out
	keep.Secret = bytes.Clone(out.Secret)
	e.seen = append(e.seen, keep)
	if e.get != nil {
		out = e.get(r, out)
	}
	return out, nil
}

func TestSecurityKey(t *testing.T) {
	sim := simtest.Start(t)
	ctx := context.Background()
	desk := &evil{Desk: &ctap.Desk{Dir: sim.Dir}}
	dir := t.TempDir()
	tok := keys.NewToken(desk, dir)
	if !tok.Present(ctx) {
		t.Fatal("key A is plugged in but not found")
	}
	a, err := tok.Enroll(ctx, rp, pin("1234"))
	if err != nil {
		t.Fatal(err)
	}
	if !a.UV {
		t.Fatal("a key with a PIN was added without it")
	}
	s1, s2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	x, err := tok.Secret(ctx, rp, a, pin("1234"), s1)
	if err != nil {
		t.Fatal(err)
	}
	same, err := keys.NewToken(desk, dir).Secret(ctx, rp, a, pin("1234"), s1) // after a restart
	if err != nil || !bytes.Equal(x, same) {
		t.Fatalf("the secret changed: %v", err)
	}
	if y, err := tok.Secret(ctx, rp, a, pin("1234"), s2); err != nil || bytes.Equal(x, y) {
		t.Fatalf("another salt gave the same secret, or %v", err)
	}
	for _, g := range desk.seen {
		if bytes.Equal(g.Secret, x) {
			t.Fatal("the desktop saw the final secret")
		}
	}

	t.Run("stolen secret alone", func(t *testing.T) {
		// Another service folder has another half: the same key, the same
		// salt and the same answer still give nothing.
		if _, err := keys.NewToken(desk, t.TempDir()).Secret(ctx, rp, a, pin("1234"), s1); !errors.Is(err, port.ErrNoCredential) {
			t.Fatal(err)
		}
	})
	t.Run("replay", func(t *testing.T) {
		old := desk.seen[0]
		desk.get = func(keys.GetRequest, keys.GetResult) keys.GetResult { return old }
		defer func() { desk.get = nil }()
		if _, err := tok.Secret(ctx, rp, a, pin("1234"), s1); err == nil || !strings.Contains(err.Error(), "not signed") {
			t.Fatalf("an old answer was taken: %v", err)
		}
	})
	t.Run("changed", func(t *testing.T) {
		defer func() { desk.get = nil }()
		for name, f := range map[string]func(*keys.GetResult){
			"signature": func(g *keys.GetResult) { g.Sig[len(g.Sig)-1] ^= 1 },
			"no sign":   func(g *keys.GetResult) { g.Sig = nil },
			"nobody":    func(g *keys.GetResult) { g.AuthData[32] &^= 1 },
			"no PIN":    func(g *keys.GetResult) { g.AuthData[32] &^= 4 },
			"counter":   func(g *keys.GetResult) { g.AuthData[36]++ },
			"other app": func(g *keys.GetResult) { g.AuthData[0]++ },
			"short":     func(g *keys.GetResult) { g.AuthData = g.AuthData[:20] },
		} {
			desk.get = func(_ keys.GetRequest, g keys.GetResult) keys.GetResult { f(&g); return g }
			if _, err := tok.Secret(ctx, rp, a, pin("1234"), s1); err == nil {
				t.Fatalf("%s: accepted", name)
			}
		}
	})
	t.Run("wrong PIN then right", func(t *testing.T) {
		n := 0
		got, err := tok.Secret(ctx, rp, a, func(_ context.Context, tries int) (string, error) {
			if n++; n == 1 {
				return "0000", nil
			}
			if tries != 7 {
				t.Errorf("tries left %d, want 7", tries)
			}
			return "1234", nil
		}, s1)
		if err != nil || !bytes.Equal(got, x) || n != 2 {
			t.Fatalf("%v after %d tries", err, n)
		}
	})
	t.Run("declined, and cancelled while waiting", func(t *testing.T) {
		sim.Auto("a", false)
		defer sim.Auto("a", true)
		answered := make(chan error, 1)
		go func() { answered <- sim.Answer("a", false) }()
		if _, err := tok.Secret(ctx, rp, a, pin("1234"), s1); !errors.Is(err, port.ErrDeclined) {
			t.Fatal(err)
		}
		if err := <-answered; err != nil {
			t.Fatal(err)
		}
		short, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		t0 := time.Now()
		if _, err := tok.Secret(short, rp, a, pin("1234"), s1); !errors.Is(err, port.ErrNotTouched) || time.Since(t0) > 3*time.Second {
			t.Fatalf("%v after %v", err, time.Since(t0))
		}
	})
	t.Run("a second key", func(t *testing.T) {
		if _, err := tok.EnrollExcluding(ctx, rp, pin("1234"), []port.Credential{a}); !errors.Is(err, port.ErrAlreadyRegistered) {
			t.Fatal(err)
		}
		if tok.PresentOther(ctx, rp, []port.Credential{a}) {
			t.Fatal("found another key")
		}
		sim.Plug("b", true)
		if !tok.PresentOther(ctx, rp, []port.Credential{a}) {
			t.Fatal("key B not found")
		}
		b, err := tok.EnrollExcluding(ctx, rp, pin("5678"), []port.Credential{a})
		if err != nil {
			t.Fatal(err)
		}
		// B's honest answer, given for A.
		desk.get = func(r keys.GetRequest, _ keys.GetResult) keys.GetResult {
			r.ID, r.PIN = b.ID, "5678"
			g, err := desk.Desk.Get(ctx, r)
			if err != nil {
				t.Error(err)
			}
			return g
		}
		if _, err := tok.Secret(ctx, rp, a, pin("1234"), s1); err == nil {
			t.Fatal("another key's answer was taken")
		}
		desk.get = nil
		sim.Plug("a", false)
		if _, err := tok.Secret(ctx, rp, a, pin("1234"), s1); !errors.Is(err, port.ErrNoCredential) {
			t.Fatal(err)
		}
		sim.Plug("b", false)
		if _, err := tok.Secret(ctx, rp, a, pin("1234"), s1); !errors.Is(err, port.ErrNoKey) {
			t.Fatal(err)
		}
	})
}

func TestHello(t *testing.T) {
	sim := simtest.Start(t)
	ctx := context.Background()
	desk := &evil{Desk: &ctap.Desk{Dir: t.TempDir(), Hello: filepath.Join(sim.Dir, "a.sock"), HelloPIN: "1234"}}
	dir := t.TempDir()
	h := keys.NewHello(desk, dir)
	if a := h.Availability(ctx); a != biometric.Available {
		t.Fatal(a)
	}
	if r, err := h.Approve(ctx, biometric.Request{Reason: "x"}); err != nil || r != biometric.Unavailable {
		t.Fatalf("approved with no key: %v %v", r, err)
	}
	k, err := h.CreateKey(ctx, "vaults")
	if err != nil {
		t.Fatal(err)
	}
	n := len(desk.seen)
	blob, err := h.Wrap(ctx, k, []byte("master"))
	if err != nil || len(desk.seen) != n {
		t.Fatalf("sealing asked for Hello, or %v", err)
	}
	// Sealing goes only to the public key that came with the new key.
	if k.PublicKey == "" {
		t.Fatal("the new key came without its public key")
	}
	if _, err := h.Wrap(ctx, sealer.KeyRef{ID: k.ID, Label: k.Label}, []byte("master")); !errors.Is(err, sealer.ErrNoPublicKey) {
		t.Fatalf("sealed without a recorded public key: %v", err)
	}
	if _, err := h.Wrap(ctx, sealer.KeyRef{ID: k.ID, Label: k.Label, PublicKey: "AAAA"}, []byte("master")); !errors.Is(err, sealer.ErrKeyMismatch) {
		t.Fatalf("sealed to another public key: %v", err)
	}
	h = keys.NewHello(desk, dir)
	got, used, err := h.UnwrapKey(ctx, k, blob, "Unlock prod")
	if err != nil || string(got) != "master" || len(desk.why) != 1 || desk.why[0] != "Unlock prod" {
		t.Fatalf("%q %v %v", got, err, desk.why)
	}
	if stored, err := h.StoredPublicKey(ctx, k); err != nil || used != k.PublicKey || stored != k.PublicKey {
		t.Fatalf("public key: used %q, stored %q, recorded %q (%v)", used, stored, k.PublicKey, err)
	}
	if _, err := h.Unwrap(ctx, k, blob, "no"); !errors.Is(err, sealer.ErrNotApproved) {
		t.Fatal(err)
	}
	if r, err := h.Approve(ctx, biometric.Request{Reason: "Pair Claude"}); err != nil || r != biometric.Approved {
		t.Fatal(r, err)
	}
	old := desk.seen[len(desk.seen)-1]
	desk.get = func(keys.GetRequest, keys.GetResult) keys.GetResult { return old }
	if r, err := h.Approve(ctx, biometric.Request{Reason: "Pair Claude"}); err == nil {
		t.Fatalf("a replayed approval gave %v", r)
	}
	desk.get = nil
	blob[len(blob)-1] ^= 1
	if _, err := h.Unwrap(ctx, k, blob, "x"); err == nil {
		t.Fatal("opened a changed blob")
	}
	if err := h.Delete(ctx, k); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Wrap(ctx, k, nil); !errors.Is(err, sealer.ErrUnknownKey) {
		t.Fatal(err)
	}
	if es, _ := os.ReadDir(dir); len(es) != 0 {
		t.Fatal("something was left behind")
	}
	if (&ctap.Desk{}).Ready(ctx, keys.Hello, "", nil) != keys.ErrNone {
		t.Fatal("Hello without a key")
	}
}

// Windows 11 gives the secret with the new credential: then setup asks once
// less, and what is sealed opens all the same.
func TestHelloSecretAtOnce(t *testing.T) {
	sim := simtest.Start(t)
	ctx := context.Background()
	desk := &evil{atOnce: true, Desk: &ctap.Desk{Dir: t.TempDir(), Hello: filepath.Join(sim.Dir, "a.sock"), HelloPIN: "1234"}}
	h := keys.NewHello(desk, t.TempDir())
	k, err := h.CreateKey(ctx, "vaults")
	if err != nil || len(desk.seen) != 0 {
		t.Fatalf("asked %d times more, %v", len(desk.seen), err)
	}
	blob, err := h.Wrap(ctx, k, []byte("master"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := h.Unwrap(ctx, k, blob, "Finish"); err != nil || string(got) != "master" || len(desk.seen) != 1 {
		t.Fatalf("%q %v", got, err)
	}
}
