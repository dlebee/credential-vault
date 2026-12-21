//go:build fakes

package engine_test

import (
	"context"
	"errors"
	"testing"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/ports/biometric"
)

// yesApprover is a Touch ID approver that approves everything. If any route
// reached it on an installation that uses the unlock rule, the rule would be
// bypassed.
type yesApprover struct{ asked *int }

func (a yesApprover) Approve(context.Context, biometric.Request) (biometric.Result, error) {
	*a.asked++
	return biometric.Approved, nil
}

// Every engine approval route asks the installation's unlock rule, never
// the configured Touch ID approver: the engine's own Approve, the approver
// it hands to the app and MCP (Engine.Approver), and the trust-the-files
// approval. Here the rule's Touch ID (the enclave) declines while the
// configured approver would say yes.
func TestEngineApprovalsAskTheRuleNotTheTouchIDApprover(t *testing.T) {
	asked := 0
	h := newHarness(t, func(cfg *engine.Config) { cfg.Approver = yesApprover{asked: &asked} })
	h.setup()
	asked = 0
	ctx := context.Background()

	decline := func() {
		t.Helper()
		if err := h.bio.Script(biometric.Cancelled); err != nil {
			t.Fatal(err)
		}
	}
	decline()
	if err := h.eng.Approve(ctx, "", "Turn on installing plugins from a development folder"); err == nil {
		t.Fatal("Engine.Approve approved while the rule declined")
	}
	decline()
	res, err := h.eng.Approver().Approve(ctx, biometric.Request{Reason: "Pair Claude"})
	if err != nil || res == biometric.Approved {
		t.Fatalf("Engine.Approver (app and MCP routes): %s, %v", res, err)
	}
	if asked != 0 {
		t.Fatalf("the configured Touch ID approver was asked %d times", asked)
	}

	// The rule met: approved, still without the configured approver.
	h.approve(1)
	if err := h.eng.Approve(ctx, "", "Turn on installing plugins from a development folder"); err != nil {
		t.Fatalf("rule met: %v", err)
	}
	h.approve(1)
	if res, err := h.eng.Approver().Approve(ctx, biometric.Request{Reason: "Pair Claude"}); err != nil || res != biometric.Approved {
		t.Fatalf("rule met through Engine.Approver: %s, %v", res, err)
	}
	if asked != 0 {
		t.Fatalf("the configured Touch ID approver was asked %d times", asked)
	}
}

// A withdrawn request is an error from every route, never an approval.
func TestEngineApprovalWithdrawn(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := h.eng.Approve(ctx, "", "Pair Claude"); err == nil {
		t.Fatal("approved a withdrawn request")
	}
	res, err := h.eng.Approver().Approve(ctx, biometric.Request{Reason: "Pair Claude"})
	if err == nil || res == biometric.Approved || !errors.Is(err, context.Canceled) {
		t.Fatalf("withdrawn: %s, %v", res, err)
	}
}
