//go:build fakes

package engine_test

import (
	"context"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/rules"
)

// A temporary rule is watched while the vault is open: at its end it is
// dropped and recorded without anyone touching the rules.
func TestTemporaryRuleEnds(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	h.approve(1)
	r, err := h.eng.AddRule(context.Background(), "prod", rules.AddRequest{Host: "kv.example.com", For: 2 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ended := func() int {
		got, err := h.eng.Audit("prod", audit.Filter{Kind: rules.EventExpire})
		if err != nil {
			t.Fatal(err)
		}
		return len(got)
	}
	listed := func() bool {
		list, err := h.eng.Rules("prod")
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range list {
			if x.Host == r.Host {
				return true
			}
		}
		return false
	}
	for range 3 {
		h.clock.Advance(30 * time.Second)
	}
	if !listed() || ended() != 0 {
		t.Fatal("ended early")
	}
	for len(h.eng.Events()) > 0 {
		<-h.eng.Events()
	}
	h.clock.Advance(30 * time.Second)
	waitEvent(t, h.eng.Events(), func(ev engine.Event) bool { return ev.Kind == engine.EventRules && ev.Vault == "prod" })
	if listed() || ended() != 1 {
		t.Fatalf("listed %v, %d expire entries", listed(), ended())
	}
}
