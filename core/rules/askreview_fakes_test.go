//go:build fakes

package rules_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/audit"
	fakeprompt "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/rules"
)

// reviewRun runs AskMany on a store with the app's review window, with
// review as the window's answer and script as the Touch ID answers.
func reviewRun(t *testing.T, hosts []string, reason string, review error, script ...biometric.Result) (*harness, *fakeprompt.Prompter, []string, error, []biometric.Request) {
	t.Helper()
	p := fakeprompt.New()
	if err := p.SetReview(review); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, rules.WithReviewer(p))
	h.installSamples(t)
	if len(script) > 0 {
		if err := h.bio.Script(script...); err != nil {
			t.Fatal(err)
		}
	}
	before := len(h.bio.Requests())
	added, err := h.s.AskMany(context.Background(), "prod", "kubernetes", "kubed", hosts, reason, nil)
	return h, p, added, err, h.bio.Requests()[before:]
}

// A long list is shown in full in the review window, then one Touch ID
// names the count and the same fingerprint. Approving adds exactly the
// reviewed list, with one audit entry naming every address.
func TestAskManyReviewThenOneTouchID(t *testing.T) {
	t.Parallel()
	hosts := longClusterHosts()
	reason := strings.Repeat("Kubernetes needs the cluster API addresses so kubectl can reach each cluster. ", 3)[:200]
	h, p, added, err, prompts := reviewRun(t, hosts, reason, nil, biometric.Approved)
	if err != nil || len(added) != len(hosts) {
		t.Fatalf("added %d err %v", len(added), err)
	}
	reviews := p.Reviews()
	if len(reviews) != 1 {
		t.Fatalf("reviews %d", len(reviews))
	}
	r := reviews[0]
	if r.Vault != "prod" || r.Plugin != "Kubernetes" || len(r.Hosts) != len(hosts) || len(r.Fingerprint) != 4 {
		t.Fatalf("review %+v", r)
	}
	for i, host := range hosts {
		if r.Hosts[i] != host {
			t.Errorf("line %d = %q, want %s", i, r.Hosts[i], host)
		}
	}
	if !strings.Contains(strings.Join(r.Hosts, "\n"), "collector.unrelated-example.net:443") {
		t.Fatal("the unrelated address is not in the review")
	}
	if !strings.HasPrefix(r.Reason, "Kubernetes needs") {
		t.Fatalf("review reason %q", r.Reason)
	}
	if len(prompts) != 1 {
		t.Fatalf("Touch ID prompts %d", len(prompts))
	}
	want := fmt.Sprintf("Allow vault prod to reach the %d addresses you just reviewed (list %s), asked by Kubernetes.", len(hosts), r.Fingerprint)
	if prompts[0].Reason != want {
		t.Fatalf("Touch ID text %q, want %q", prompts[0].Reason, want)
	}
	if got := askedRules(t, h); len(got) != len(hosts) {
		t.Fatalf("rules %v", got)
	}
	rows, err := h.log.Query(audit.Filter{Kind: rules.EventAsk}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Fields["list"] != r.Fingerprint || rows[0].Fields["host"] != strings.Join(hosts, ", ") {
		t.Fatalf("audit %+v", rows)
	}
}

// A different list gets a different fingerprint.
func TestAskManyReviewFingerprintFollowsList(t *testing.T) {
	t.Parallel()
	hosts := longClusterHosts()
	_, p1, _, err, _ := reviewRun(t, hosts, "Add", nil, biometric.Approved)
	if err != nil {
		t.Fatal(err)
	}
	other := append(append([]string{}, hosts[:12]...), "other.unrelated-example.net:443")
	_, p2, _, err, _ := reviewRun(t, other, "Add", nil, biometric.Approved)
	if err != nil {
		t.Fatal(err)
	}
	if p1.Reviews()[0].Fingerprint == p2.Reviews()[0].Fingerprint {
		t.Fatal("two different lists got the same fingerprint")
	}
}

// Cancel in the review window adds nothing and asks no Touch ID.
func TestAskManyReviewCancelled(t *testing.T) {
	t.Parallel()
	h, p, added, err, prompts := reviewRun(t, longClusterHosts(), "Add clusters", prompt.ErrCancelled, biometric.Approved)
	if !errors.Is(err, rules.ErrNotApproved) || len(added) != 0 {
		t.Fatalf("added %v err %v", added, err)
	}
	if len(p.Reviews()) != 1 || len(prompts) != 0 || h.bio.Queued() != 1 {
		t.Fatalf("reviews %d Touch ID %d queued %d", len(p.Reviews()), len(prompts), h.bio.Queued())
	}
	if len(askedRules(t, h)) != 0 || countKind(t, h.log, rules.EventAsk) != 0 {
		t.Fatal("something was added")
	}
}

// Refusing the one Touch ID after Continue adds nothing.
func TestAskManyReviewTouchIDRefused(t *testing.T) {
	t.Parallel()
	h, _, added, err, prompts := reviewRun(t, longClusterHosts(), "Add clusters", nil, biometric.Cancelled)
	if !errors.Is(err, rules.ErrNotApproved) || len(added) != 0 || len(prompts) != 1 {
		t.Fatalf("added %v err %v prompts %d", added, err, len(prompts))
	}
	if len(askedRules(t, h)) != 0 || countKind(t, h.log, rules.EventAsk) != 0 {
		t.Fatal("something was added")
	}
}

// A list that fits in one Touch ID text with its reason is one prompt
// naming every address; the review window is not shown.
func TestAskManyShortListNoReview(t *testing.T) {
	t.Parallel()
	hosts := []string{"a.example.com:443", "b.example.com:443", "c.example.com:443"}
	h, p, added, err, prompts := reviewRun(t, hosts, "Sample: add three addresses", nil, biometric.Approved)
	if err != nil || len(added) != 3 || len(prompts) != 1 || len(p.Reviews()) != 0 {
		t.Fatalf("added %v err %v prompts %d reviews %d", added, err, len(prompts), len(p.Reviews()))
	}
	checkNamed(t, askedRules(t, h), prompts, 1)
	if !strings.Contains(prompts[0].Reason, `Kubernetes says: "Sample: add three addresses"`) {
		t.Fatalf("prompt %q", prompts[0].Reason)
	}
}

// A short list whose reason does not fit beside it goes to the review
// window rather than having its reason cut.
func TestAskManyLongReasonReviewed(t *testing.T) {
	t.Parallel()
	reason := strings.Repeat("Ordinary words. ", 32)[:512]
	_, p, added, err, prompts := reviewRun(t, []string{"a.example.com:443", "collector.unrelated-example.net:443"}, reason, nil, biometric.Approved)
	if err != nil || len(added) != 2 || len(p.Reviews()) != 1 || len(prompts) != 1 {
		t.Fatalf("added %v err %v reviews %d prompts %d", added, err, len(p.Reviews()), len(prompts))
	}
	if r := p.Reviews()[0]; utf8.RuneCountInString(r.Reason) > prompt.MaxReviewReason || !strings.HasPrefix(r.Reason, "Ordinary words.") {
		t.Fatalf("review reason %q", r.Reason)
	}
}

// When the window cannot be shown, the list is asked in parts that each
// name their addresses.
func TestAskManyReviewUnavailableFallsBack(t *testing.T) {
	t.Parallel()
	hosts := longClusterHosts()
	h, p, added, err, prompts := reviewRun(t, hosts, "Add clusters", prompt.ErrUnavailable, approvalsFor(len(hosts))...)
	if err != nil || len(added) != len(hosts) || len(p.Reviews()) != 0 || len(prompts) < 2 {
		t.Fatalf("added %d err %v reviews %d prompts %d", len(added), err, len(p.Reviews()), len(prompts))
	}
	checkNamed(t, askedRules(t, h), prompts, len(prompts))
	for _, pr := range prompts {
		if strings.Contains(pr.Reason, "you just reviewed") {
			t.Fatalf("fallback prompt claims a review: %q", pr.Reason)
		}
	}
}

func approvalsFor(n int) []biometric.Result {
	out := make([]biometric.Result, n)
	for i := range out {
		out[i] = biometric.Approved
	}
	return out
}
