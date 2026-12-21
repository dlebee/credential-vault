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

// openRule asks the rule's methods to open it, the way unlocking does: a
// declined prompt moves on to the next option (see [openRuleWith]).
func openRule(ctx context.Context, impl map[string]Method, recs []MethodRecord, r *ruleDisk, label string, check []byte, reason string) (key []byte, used []string, err error) {
	return openRuleWith(ctx, impl, recs, r, label, check, reason, ruleAsk{})
}

// ruleAsk says how openRuleWith treats a declined prompt.
type ruleAsk struct {
	// preferred is the security key asked first among keys.
	preferred string
	// stopOnDecline ends the whole request at the first decline (a
	// cancelled Touch ID sheet or confirmation, an untouched key): the
	// person said no, so no later method is asked. Approvals use it.
	// Unlocking does not: there a cancel moves on to the next option.
	stopOnDecline bool
	// only, when set, is the one method asked for its slot: the person's
	// choice for this request, or the primary method. Its slot is asked
	// first; if that method does not answer, the request ends there (no
	// other method is tried in its place: a backup is chosen by hand).
	// Other slots are still asked, in order, when K needs them.
	only string
}

// unavailable reports a method that cannot answer at all right now: no
// Touch ID on this Mac (or it is locked out), a key or passkey that is not
// there, a method that cannot show an approval's reason. It is skipped
// whatever the person wants; it is not their choice.
func unavailable(err error) bool {
	return errors.Is(err, sealer.ErrUnknownKey) || errors.Is(err, sealer.ErrNoBiometry)
}

// openRuleWith asks the rule's methods, slot by slot and option by option,
// until K slots answered, then rebuilds and checks the key. used lists the
// method ids that answered, for the audit.
//
//   - An unavailable method (see [unavailable]) and a retired one
//     (ErrKeyInvalidated) are skipped: the next option is asked.
//   - A declined prompt (ErrNotApproved) moves on too, unless
//     ask.stopOnDecline: then the request ends there.
//   - Any other error ends the request with that error.
//   - Once the slots left cannot reach K, nothing more is asked.
//
// The threshold never changes: only K answered slots, each with its own
// share, rebuild a key, and it must match check.
func openRuleWith(ctx context.Context, impl map[string]Method, recs []MethodRecord, r *ruleDisk, label string, check []byte, reason string, ask ruleAsk) (key []byte, used []string, err error) {
	if err := r.validate(); err != nil {
		return nil, nil, err
	}
	var got []shamir.Share
	defer func() {
		for _, s := range got {
			wipe(s.Y)
		}
	}()
	var declined, retired, gone error
	notMet := func() error {
		// The most telling reason first: a method that is broken for good
		// (fingerprints changed, a passkey whose secret drifted), so the
		// person learns of it; then their own no; then a method that was
		// simply not there.
		for _, e := range []error{retired, declined, gone} {
			if e != nil {
				return fmt.Errorf("%w: %w", ErrRuleNotMet, e)
			}
		}
		return ErrRuleNotMet
	}
	slots := r.Slots
	first := -1
	if ask.only != "" {
		for i, s := range r.Slots {
			for _, o := range s.Options {
				if o.Method == ask.only {
					first = i
				}
			}
		}
		if first < 0 {
			return nil, nil, fmt.Errorf("vaults: unlock method %q: %w", ask.only, ErrNotInRule)
		}
		slots = append([]slotDisk{r.Slots[first]}, append(append([]slotDisk{}, r.Slots[:first]...), r.Slots[first+1:]...)...)
	}
	for i, s := range slots {
		if len(got) == r.K {
			break
		}
		if len(got)+len(slots)-i < r.K {
			break // the slots left cannot reach K: ask no one in vain
		}
		options := s.Options
		if i == 0 && first >= 0 {
			for _, o := range s.Options {
				if o.Method == ask.only {
					options = []optionDisk{o}
					// A security key stands for all of them: the preferred
					// key is asked first, and another that is plugged in
					// answers when it is missing.
					if rec, ok := findMethod(recs, o.Method); ok && rec.Kind == MethodFIDO2 {
						options = nil
						for _, p := range s.Options {
							if r, ok := findMethod(recs, p.Method); ok && r.Kind == MethodFIDO2 {
								options = append(options, p)
							}
						}
					}
				}
			}
		}
		options = keyOrder(ctx, options, recs, impl, ask.preferred)
		answered := len(got)
		for _, o := range options {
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
				switch {
				case errors.Is(err, sealer.ErrNotApproved):
					if declined == nil {
						declined = err
					}
					if ask.stopOnDecline {
						return nil, used, notMet()
					}
				case errors.Is(err, sealer.ErrKeyInvalidated):
					if retired == nil {
						retired = err
					}
				case unavailable(err):
					if gone == nil {
						gone = err
					}
				default:
					return nil, used, err
				}
				continue
			}
			if len(y) != keyLen {
				wipe(y)
				return nil, used, fmt.Errorf("vaults: %s returned a %d byte share", o.Method, len(y))
			}
			got = append(got, shamir.Share{X: s.X, Y: y})
			used = append(used, o.Method)
			break
		}
		if i == 0 && first >= 0 && len(got) == answered {
			// The chosen method did not answer: no other is tried in its
			// place.
			return nil, used, fmt.Errorf("%w: %w", ErrChosenMethod, notMet())
		}
	}
	if len(got) < r.K {
		return nil, used, notMet()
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

// warmer is a method that can say whether asking it now is a touch only.
type warmer interface {
	Warm(ctx context.Context, rec MethodRecord) bool
}

// keyOrder reorders the security-key options among their own places: the
// preferred key first, then keys that already hold a live token (a touch
// only), then the rest. Other methods keep their place, so the default order is
// not changed. A preferred key that is not plugged in does not answer and the
// next is asked, so a backup works when the main key is lost.
func keyOrder(ctx context.Context, options []optionDisk, recs []MethodRecord, impl map[string]Method, preferred string) []optionDisk {
	if len(options) < 2 {
		return options
	}
	var at []int
	var pref, warm, cold []optionDisk
	for i, o := range options {
		rec, ok := findMethod(recs, o.Method)
		if !ok {
			continue
		}
		w, ok := impl[rec.Kind].(warmer)
		if !ok {
			continue
		}
		at = append(at, i)
		switch {
		case o.Method == preferred:
			pref = append(pref, o)
		case w.Warm(ctx, rec):
			warm = append(warm, o)
		default:
			cold = append(cold, o)
		}
	}
	if len(at) < 2 {
		return options
	}
	out := append([]optionDisk(nil), options...)
	for n, o := range append(append(pref, warm...), cold...) {
		out[at[n]] = o
	}
	return out
}
