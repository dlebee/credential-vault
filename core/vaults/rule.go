package vaults

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/vaults/internal/shamir"
)

// The unlock rule says which methods open the installation. It is global:
// one rule for every vault. The master key, which seals every vault's disk
// key, is split with Shamir into one share per slot; any K slots rebuild
// it. A slot counts as one method toward K and holds one or more options:
// each option seals the same share for one method. A spare security key is
// a second option in the key's slot, so "Touch ID and (key A or key B)" is
// K=2 over two slots, the second with two options. The recovery code is
// not part of the rule: it wraps the master key whole and always opens
// every vault on its own.
type ruleDisk struct {
	K     int        `json:"k"`
	Slots []slotDisk `json:"slots"`
}

type slotDisk struct {
	X       byte         `json:"x"`
	Options []optionDisk `json:"options"`
}

type optionDisk struct {
	// Method is a MethodRecord.ID from identity.json.
	Method string `json:"method"`
	// Sealed is the slot's share, sealed by that method.
	Sealed []byte `json:"sealed"`
	// Salt is method data kept with the option (a security key's salt).
	Salt []byte `json:"salt,omitempty"`
}

// ErrRuleNotMet means fewer than K slots answered: prompts were cancelled,
// or a method is gone (a changed fingerprint, a missing key).
var ErrRuleNotMet = errors.New("not enough unlock methods answered")

// errCheck means the rebuilt key is not this installation's master key.
var errCheck = fmt.Errorf("vaults: rebuilt key does not match: %w", ErrSealed)

// masterCheckLabel binds the rule's check to the master key.
const masterCheckLabel = "#master"

const maxSlots = 16

// checkOf authenticates a rebuilt key for label. Shamir cannot tell a wrong
// combination of shares from a right one.
func checkOf(key []byte, label string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte("credential-vault/v2/key-check/" + label))
	return h.Sum(nil)[:16]
}

func (r *ruleDisk) validate() error {
	if r == nil {
		return errors.New("vaults: no unlock rule")
	}
	if len(r.Slots) == 0 || len(r.Slots) > maxSlots || r.K < 1 || r.K > len(r.Slots) {
		return fmt.Errorf("vaults: unlock rule needs 1 <= k <= slots <= %d", maxSlots)
	}
	xs := map[byte]bool{}
	methods := map[string]bool{}
	for _, s := range r.Slots {
		if s.X == 0 || xs[s.X] || len(s.Options) == 0 {
			return errors.New("vaults: unlock rule has a bad slot")
		}
		xs[s.X] = true
		for _, o := range s.Options {
			// One method in two slots would let one prompt count twice.
			if o.Method == "" || methods[o.Method] || len(o.Sealed) == 0 {
				return errors.New("vaults: unlock rule names a method twice or seals nothing")
			}
			methods[o.Method] = true
		}
	}
	return nil
}

// ruleMethods lists the method ids of a rule, slot by slot.
func (r *ruleDisk) methodIDs() [][]string {
	out := make([][]string, len(r.Slots))
	for i, s := range r.Slots {
		for _, o := range s.Options {
			out[i] = append(out[i], o.Method)
		}
	}
	return out
}

func findMethod(recs []MethodRecord, id string) (MethodRecord, bool) {
	for _, r := range recs {
		if r.ID == id {
			return r, true
		}
	}
	return MethodRecord{}, false
}

// protect splits a key over slots (each a list of method ids) and seals each
// share for every option of its slot.
func protect(ctx context.Context, impl map[string]Method, recs []MethodRecord, key []byte, k int, slots [][]string) (*ruleDisk, error) {
	shares, err := shamir.Split(key, len(slots), k)
	if err != nil {
		return nil, fmt.Errorf("vaults: unlock rule: %w", err)
	}
	defer func() {
		for _, s := range shares {
			wipe(s.Y)
		}
	}()
	r := &ruleDisk{K: k}
	for i, ids := range slots {
		slot := slotDisk{X: shares[i].X}
		for _, id := range ids {
			rec, ok := findMethod(recs, id)
			if !ok {
				return nil, fmt.Errorf("vaults: unlock method %q is not registered", id)
			}
			m, ok := impl[rec.Kind]
			if !ok {
				return nil, fmt.Errorf("vaults: unlock method kind %q is not built in", rec.Kind)
			}
			sealed, err := m.Wrap(ctx, rec, shares[i].Y)
			if err != nil {
				return nil, fmt.Errorf("vaults: seal for %s: %w", id, err)
			}
			slot.Options = append(slot.Options, optionDisk{Method: id, Sealed: sealed})
		}
		r.Slots = append(r.Slots, slot)
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	return r, nil
}

// openRule asks the rule's methods, slot by slot and option by option, until
// K slots answered, then rebuilds and checks the key. used lists the
// method ids that answered, for the audit. A cancelled prompt or a gone
// method moves on to the next option; any other error stops.
func openRule(ctx context.Context, impl map[string]Method, recs []MethodRecord, r *ruleDisk, label string, check []byte, reason string) (key []byte, used []string, err error) {
	if err := r.validate(); err != nil {
		return nil, nil, err
	}
	var got []shamir.Share
	defer func() {
		for _, s := range got {
			wipe(s.Y)
		}
	}()
	var stop error
	for _, s := range r.Slots {
		if len(got) == r.K {
			break
		}
		for _, o := range s.Options {
			rec, ok := findMethod(recs, o.Method)
			if !ok {
				continue
			}
			m, ok := impl[rec.Kind]
			if !ok {
				continue
			}
			y, err := m.Unwrap(ctx, rec, o.Sealed, reason)
			if err != nil {
				if errors.Is(err, sealer.ErrNotApproved) || errors.Is(err, sealer.ErrKeyInvalidated) || errors.Is(err, sealer.ErrUnknownKey) {
					if stop == nil || errors.Is(err, sealer.ErrKeyInvalidated) {
						stop = err
					}
					continue
				}
				return nil, used, err
			}
			if len(y) != keyLen {
				wipe(y)
				return nil, used, fmt.Errorf("vaults: %s returned a %d byte share", o.Method, len(y))
			}
			got = append(got, shamir.Share{X: s.X, Y: y})
			used = append(used, o.Method)
			break
		}
	}
	if len(got) < r.K {
		// Keep the sealer's own error when one method stopped the rule, so
		// callers still see ErrNotApproved or ErrKeyInvalidated.
		if stop != nil {
			return nil, used, fmt.Errorf("%w: %w", ErrRuleNotMet, stop)
		}
		return nil, used, ErrRuleNotMet
	}
	key, err = shamir.Combine(got)
	if err != nil {
		return nil, used, fmt.Errorf("vaults: unlock rule: %w", err)
	}
	if len(check) == 0 || !hmac.Equal(checkOf(key, label), check) {
		wipe(key)
		return nil, used, errCheck
	}
	return key, used, nil
}
