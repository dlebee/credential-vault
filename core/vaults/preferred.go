package vaults

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// ErrPreferredKey: the preferred security key cannot be removed while others
// exist. ErrLastKeyDefault: the last security key cannot be removed while
// security keys are the default method.
var (
	ErrPreferredKey   = errors.New("vaults: unlock method: set another key as preferred first")
	ErrLastKeyDefault = errors.New("vaults: unlock method: add another unlock method and make it the default first")
	// ErrDefaultMethod: the default method cannot be removed or stopped; make
	// another the default first.
	ErrDefaultMethod = errors.New("vaults: unlock method: make another method the default first")
)

// defaultMethodID is the method set as the default: the primary while it is in
// the rule, else "" (no default is set; [Manager.EnsureDefault] repairs that).
func defaultMethodID(id *identityDisk) string {
	if id == nil || id.Rule == nil || !inSlots(id.Rule.methodIDs(), id.Primary) {
		return ""
	}
	return id.Primary
}

// checkDefaultRemoval refuses taking the default method out (a security key is
// covered by its own guards).
func checkDefaultRemoval(id *identityDisk, remove string) error {
	rec, ok := findMethod(id.Methods, remove)
	if !ok || rec.Kind == MethodFIDO2 {
		return nil
	}
	if defaultMethodID(id) == remove {
		return ErrDefaultMethod
	}
	return nil
}

// EnsureDefault repairs an installation with several methods and no default
// (the primary is empty or no longer in the rule): the first method of the rule
// becomes the default, a security key standing for its preferred key. It returns
// the method id it picked, or "" when nothing was needed. A default only says
// which method is asked first; it changes no one's access, so nothing is asked.
func (m *Manager) EnsureDefault(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, err := loadIdentity(m.root)
	if err != nil || cur == nil || !cur.ruled() || cur.Rule.K != 1 || len(cur.Rule.Slots) != 1 || len(cur.Rule.Slots[0].Options) < 2 {
		return "", err
	}
	if inSlots(cur.Rule.methodIDs(), cur.Primary) {
		return "", nil
	}
	pick := cur.Rule.Slots[0].Options[0].Method
	if r, ok := findMethod(cur.Methods, pick); ok && r.Kind == MethodFIDO2 {
		pick = preferredKeyID(cur)
		if !inSlots(cur.Rule.methodIDs(), pick) {
			return "", nil
		}
	}
	next := *cur
	next.Primary = pick
	if err := m.writeIdentity(&next); err != nil {
		return "", err
	}
	return pick, nil
}

// preferredKeyID is the security key asked first: the stored one while it
// still exists, else the first key added ("" when there is none).
func preferredKeyID(id *identityDisk) string {
	if id == nil {
		return ""
	}
	first := ""
	for _, r := range id.Methods {
		if r.Kind != MethodFIDO2 {
			continue
		}
		if r.ID == id.PreferredKey {
			return r.ID
		}
		if first == "" {
			first = r.ID
		}
	}
	return first
}

func keyCount(id *identityDisk) int {
	n := 0
	for _, r := range id.Methods {
		if r.Kind == MethodFIDO2 {
			n++
		}
	}
	return n
}

// keysAreDefault says whether security keys are the default method: the
// primary is a key, or no primary is set and the rule's first method is one.
func keysAreDefault(id *identityDisk) bool {
	def := id.Primary
	if def == "" && id.Rule != nil && len(id.Rule.Slots) > 0 && len(id.Rule.Slots[0].Options) > 0 {
		def = id.Rule.Slots[0].Options[0].Method
	}
	r, ok := findMethod(id.Methods, def)
	return ok && r.Kind == MethodFIDO2
}

// checkKeyRemoval enforces the two guards on removing a security key; both are
// refused before anything is asked.
func checkKeyRemoval(id *identityDisk, remove string) error {
	rec, ok := findMethod(id.Methods, remove)
	if !ok || rec.Kind != MethodFIDO2 {
		return nil
	}
	if n := keyCount(id); n >= 2 {
		if remove == preferredKeyID(id) {
			return ErrPreferredKey
		}
	} else if keysAreDefault(id) {
		return ErrLastKeyDefault
	}
	return nil
}

// SetPreferredKey makes a security key the one asked first. It changes no one's
// access (every key still opens), so it needs no approval, like a rename.
func (m *Manager) SetPreferredKey(ctx context.Context, id string) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, err := loadIdentity(m.root)
	if err != nil {
		return err
	}
	if cur == nil || !cur.ruled() {
		return fmt.Errorf("vaults: unlock method: %w", ErrNoInstallation)
	}
	i := slices.IndexFunc(cur.Methods, func(r MethodRecord) bool { return r.ID == id && r.Kind == MethodFIDO2 })
	if i < 0 {
		return fmt.Errorf("vaults: unlock method: no security key called %q", id)
	}
	next := *cur
	next.PreferredKey = id
	return m.writeIdentity(&next)
}
