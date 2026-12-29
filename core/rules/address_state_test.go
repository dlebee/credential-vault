package rules

import (
	"errors"
	"testing"
	"time"
)

// A rules file in which anything but a Kevaso plugin's own ask brings an
// address does not load.
func TestAddressRuleClaims(t *testing.T) {
	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		src source
		ok  bool
	}{
		{source{Plugin: "kevaso", Kind: Asked}, true},
		{source{Plugin: "kevaso-admin", Kind: Asked}, true},
		{source{Plugin: "git", Kind: Asked}, false},
		{source{Kind: Manual}, false},
	} {
		st := &fileState{Version: stateVersion, Vault: "prod", Plugins: map[string]*pluginState{},
			Rules: []storedRule{{Host: "10.1.2.3:6443", Vault: "prod", Kind: c.src.Kind, AddedAt: now, Sources: []source{c.src}}}}
		if err := st.validate(); (err == nil) != c.ok || (!c.ok && !errors.Is(err, ErrIP)) {
			t.Errorf("%+v: %v", c.src, err)
		}
	}
}
