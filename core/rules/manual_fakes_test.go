//go:build fakes

package rules_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/statemac"
)

func (h *harness) reaches(t *testing.T, host string) bool {
	t.Helper()
	d, err := h.s.Allowed("prod", "github-cli", "cli", host, 443)
	if err != nil {
		t.Fatal(err)
	}
	return d.Allow
}

func (h *harness) answer(t *testing.T, results ...biometric.Result) {
	t.Helper()
	if err := h.bio.Script(results...); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) kinds(t *testing.T, kind string) []audit.Entry {
	t.Helper()
	got, err := h.log.Query(audit.Filter{Kind: kind}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestAddForeverThenRemove(t *testing.T) {
	h := newHarness(t)
	h.installSamples(t)
	h.answer(t, biometric.Approved)
	r, err := h.s.Add(context.Background(), "prod", rules.AddRequest{Host: "Kv.vault.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Host != "kv.vault.example.com:443" || r.Kind != rules.Manual || !r.Manual || !r.ExpiresAt.IsZero() || len(r.Plugins) != 0 {
		t.Fatalf("rule = %+v", r)
	}
	reqs := h.bio.Requests()
	if got := reqs[len(reqs)-1].Reason; got != "Allow vault prod to reach kv.vault.example.com:443 until you remove it" {
		t.Fatalf("prompt %q", got)
	}
	if !h.reaches(t, "kv.vault.example.com") || h.reaches(t, "other.vault.example.com") {
		t.Fatal("wrong hosts allowed")
	}
	// Asked again: already allowed, no second prompt.
	if _, err := h.s.Add(context.Background(), "prod", rules.AddRequest{Host: "kv.vault.example.com", For: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if n := len(h.bio.Requests()); n != len(reqs) {
		t.Fatalf("%d prompts, want %d", n, len(reqs))
	}
	if err := h.s.Remove("prod", "kv.vault.example.com:443"); err != nil {
		t.Fatal(err)
	}
	if h.reaches(t, "kv.vault.example.com") {
		t.Fatal("still allowed after Remove")
	}
	if err := h.s.Remove("prod", "github.com:443"); !errors.Is(err, rules.ErrNotManual) {
		t.Fatalf("removing a plugin's rule: %v", err)
	}
}

func TestAddExpires(t *testing.T) {
	h := newHarness(t)
	h.installSamples(t)
	h.answer(t, biometric.Approved)
	r, err := h.s.Add(context.Background(), "prod", rules.AddRequest{Host: "kv.example.com", For: 30 * time.Minute, App: "Claude Desktop", Reason: "read a secret"})
	if err != nil {
		t.Fatal(err)
	}
	if want := h.clk.now().Add(30 * time.Minute); !r.ExpiresAt.Equal(want) || r.App != "Claude Desktop" {
		t.Fatalf("rule = %+v", r)
	}
	reqs := h.bio.Requests()
	if got := reqs[len(reqs)-1].Reason; got != "Allow vault prod to reach kv.example.com:443 for 30 minutes. Claude Desktop asked: “read a secret”" {
		t.Fatalf("prompt %q", got)
	}
	h.clk.set(h.clk.now().Add(30*time.Minute - time.Second))
	if _, next, err := h.s.Expire("prod"); err != nil || !next.Equal(r.ExpiresAt) || !h.reaches(t, "kv.example.com") {
		t.Fatalf("before the end: next %v err %v", next, err)
	}
	// At the end it stops at once, before anything cleans the file up.
	h.clk.set(h.clk.now().Add(time.Second))
	if h.reaches(t, "kv.example.com") {
		t.Fatal("allowed after its end")
	}
	if hasRule(h.list(t, "prod"), "kv.example.com:443") {
		t.Fatal("listed after its end")
	}
	if _, next, err := h.s.Expire("prod"); err != nil || !next.IsZero() {
		t.Fatalf("Expire = %v %v", next, err)
	}
	raw, _ := os.ReadFile(filepath.Join(h.rulesDir, "prod.json"))
	if strings.Contains(string(raw), "kv.example.com") {
		t.Fatal("still in the file")
	}
	// Setting the clock back does not bring it back.
	h.clk.set(h.clk.now().Add(-time.Hour))
	if h.reaches(t, "kv.example.com") {
		t.Fatal("came back with the clock")
	}
	if got := h.kinds(t, rules.EventExpire); len(got) != 1 || got[0].Fields["host"] != "kv.example.com:443" {
		t.Fatalf("expire entries %+v", got)
	}
	if got := h.kinds(t, rules.EventAdd); len(got) != 1 || got[0].Fields["app"] != "Claude Desktop" || got[0].Fields["until"] == "" {
		t.Fatalf("add entries %+v", got)
	}
}

func hasRule(list []rules.Rule, host string) bool {
	for _, r := range list {
		if r.Host == host {
			return true
		}
	}
	return false
}

// Another change that happens first still records the end.
func TestExpiryRecordedByNextChange(t *testing.T) {
	h := newHarness(t)
	h.installSamples(t)
	h.answer(t, biometric.Approved)
	if _, err := h.s.Add(context.Background(), "prod", rules.AddRequest{Host: "kv.example.com", For: time.Minute}); err != nil {
		t.Fatal(err)
	}
	h.clk.set(h.clk.now().Add(time.Hour))
	if err := h.s.Block("prod", "github.com:443"); err != nil {
		t.Fatal(err)
	}
	if got := h.kinds(t, rules.EventExpire); len(got) != 1 {
		t.Fatalf("expire entries %+v", got)
	}
}

func TestAddLongerAsksAndShorterDoesNot(t *testing.T) {
	h := newHarness(t)
	h.installSamples(t)
	add := func(d time.Duration) rules.Rule {
		t.Helper()
		r, err := h.s.Add(context.Background(), "prod", rules.AddRequest{Host: "kv.example.com", For: d})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	before := len(h.bio.Requests())
	h.answer(t, biometric.Approved, biometric.Approved, biometric.Approved)
	first := add(30 * time.Minute)
	if !first.Asked {
		t.Fatal("an approved rule does not say it was asked")
	}
	// The answer for a host that is already allowed says nothing was
	// asked: a caller must not take it for an approval.
	if same := add(10 * time.Minute); !same.ExpiresAt.Equal(first.ExpiresAt) || same.Asked {
		t.Fatalf("a shorter request changed the end or says it was asked: %+v", same)
	}
	if longer := add(time.Hour); !longer.ExpiresAt.After(first.ExpiresAt) || !longer.Asked {
		t.Fatal("not extended")
	}
	if forever := add(0); !forever.ExpiresAt.IsZero() || !forever.Asked {
		t.Fatal("still ends")
	}
	if again := add(time.Hour); again.Asked {
		t.Fatal("a rule without an end was asked for again")
	}
	if n := len(h.bio.Requests()) - before; n != 3 {
		t.Fatalf("%d prompts, want 3", n)
	}
}

func TestAddRefusedWithoutPrompt(t *testing.T) {
	h := newHarness(t)
	h.installSamples(t)
	for _, host := range []string{"api.github.com:443", "*.visualstudio.com:443"} {
		if err := h.s.Block("prod", host); err != nil {
			t.Fatal(err)
		}
	}
	before := len(h.bio.Requests())
	for name, tt := range map[string]struct {
		req  rules.AddRequest
		want error
	}{
		"blocked":                {rules.AddRequest{Host: "api.github.com"}, rules.ErrBlocked},
		"under a blocked name":   {rules.AddRequest{Host: "a.visualstudio.com"}, rules.ErrBlocked},
		"wildcard under a block": {rules.AddRequest{Host: "*.a.visualstudio.com"}, rules.ErrBlocked},
		"ip":                     {rules.AddRequest{Host: "8.8.8.8"}, rules.ErrIP},
		"wildcard ip":            {rules.AddRequest{Host: "*.1.2.3"}, rules.ErrIP},
		"short ip":               {rules.AddRequest{Host: "127.1:443"}, rules.ErrIP},
		"url":                    {rules.AddRequest{Host: "https://a.example.com"}, nil},
		"everything":             {rules.AddRequest{Host: "*"}, nil},
		"top-level wildcard":     {rules.AddRequest{Host: "*.com"}, nil},
		"port 0":                 {rules.AddRequest{Host: "a.example.com:0"}, nil},
		"too long":               {rules.AddRequest{Host: "a.example.com", For: 25 * time.Hour}, nil},
		"negative":               {rules.AddRequest{Host: "a.example.com", For: -time.Minute}, nil},
		"seconds":                {rules.AddRequest{Host: "a.example.com", For: 90 * time.Second}, nil},
		"app without a limit":    {rules.AddRequest{Host: "a.example.com", App: "Claude"}, nil},
		"app wildcard":           {rules.AddRequest{Host: "*.example.com", App: "Claude", For: time.Hour}, nil},
	} {
		_, err := h.s.Add(context.Background(), "prod", tt.req)
		if err == nil || (tt.want != nil && !errors.Is(err, tt.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(h.bio.Requests()); n != before {
		t.Fatalf("%d prompts", n-before)
	}
	if err := h.s.Remove("prod", "api.github.com:443"); !errors.Is(err, rules.ErrBlocked) {
		t.Fatalf("removing a blocked rule: %v", err)
	}
}

func TestAddNotApproved(t *testing.T) {
	h := newHarness(t)
	h.installSamples(t)
	h.answer(t, biometric.Cancelled, biometric.Approved)
	req := rules.AddRequest{Host: "kv.example.com", For: time.Hour, App: "Claude"}
	if _, err := h.s.Add(context.Background(), "prod", req); !errors.Is(err, rules.ErrNotApproved) {
		t.Fatalf("cancelled: %v", err)
	}
	gone := errors.New("unpaired")
	ctx := statemac.WithGate(context.Background(), func() error { return gone })
	if _, err := h.s.Add(ctx, "prod", req); !errors.Is(err, gone) {
		t.Fatalf("unpaired while asking: %v", err)
	}
	if h.reaches(t, "kv.example.com") {
		t.Fatal("allowed")
	}
}

// A block outlives the manual rule's end, and removing every plugin leaves
// a manual rule in place.
func TestManualBlockAndPlugins(t *testing.T) {
	h := newHarness(t)
	h.installSamples(t)
	h.answer(t, biometric.Approved, biometric.Approved)
	for _, host := range []string{"a.example.com", "b.example.com"} {
		if _, err := h.s.Add(context.Background(), "prod", rules.AddRequest{Host: host, For: time.Hour}); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.s.Block("prod", "a.example.com:443"); err != nil {
		t.Fatal(err)
	}
	if err := h.s.RemovePlugin("prod", "git"); err != nil {
		t.Fatal(err)
	}
	if h.reaches(t, "a.example.com") || !h.reaches(t, "b.example.com") {
		t.Fatal("wrong hosts allowed")
	}
	h.clk.set(h.clk.now().Add(2 * time.Hour))
	if _, _, err := h.s.Expire("prod"); err != nil {
		t.Fatal(err)
	}
	if !findRule(t, h.list(t, "prod"), "a.example.com:443").Blocked {
		t.Fatal("the block went away")
	}
}

func TestRemoveAskedOnlyOwnRules(t *testing.T) {
	h := newHarness(t)
	h.installSamples(t)
	h.answer(t, biometric.Approved, biometric.Approved, biometric.Approved)
	ctx := context.Background()
	for _, req := range []rules.AddRequest{
		{Host: "mine.example.com"},
		{Host: "claude.example.com", For: time.Hour, App: "Claude"},
		{Host: "blocked.example.com", For: time.Hour, App: "Claude"},
	} {
		if _, err := h.s.Add(ctx, "prod", req); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.s.Block("prod", "blocked.example.com:443"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host, app string
		want      error
	}{
		{"mine.example.com", "Claude", rules.ErrNoRule},
		{"claude.example.com", "Cursor", rules.ErrNoRule},
		{"none.example.com", "Claude", rules.ErrNoRule},
		{"blocked.example.com", "Claude", rules.ErrBlocked},
	} {
		if err := h.s.RemoveAsked("prod", c.host, c.app); !errors.Is(err, c.want) {
			t.Errorf("%s by %s: %v, want %v", c.host, c.app, err, c.want)
		}
	}
	if err := h.s.RemoveAsked("prod", "mine.example.com", ""); err == nil {
		t.Error("no app was accepted")
	}
	if err := h.s.RemoveAsked("prod", "claude.example.com", "Claude"); err != nil {
		t.Fatal(err)
	}
	if err := h.s.RemoveAsked("prod", "claude.example.com", "Claude"); !errors.Is(err, rules.ErrNoRule) {
		t.Errorf("removed twice: %v", err)
	}
}

// A rule belongs to the pairing that asked for it, by the pairing's id. A
// later pairing that took the same name is another app: it cannot remove
// the rule. A rule recorded with a name only is still matched by name.
func TestRemoveAskedIsByPairingID(t *testing.T) {
	h := newHarness(t)
	h.installSamples(t)
	h.answer(t, biometric.Approved, biometric.Approved)
	ctx := context.Background()
	for _, req := range []rules.AddRequest{
		{Host: "new.example.com", For: time.Hour, App: "Claude", AppID: "pair-1"},
		{Host: "old.example.com", For: time.Hour, App: "Claude"},
	} {
		if _, err := h.s.Add(ctx, "prod", req); err != nil {
			t.Fatal(err)
		}
	}
	if r := findRule(t, h.list(t, "prod"), "new.example.com:443"); r.App != "Claude" || r.AppID != "pair-1" {
		t.Fatalf("rule %+v", r)
	}
	// The same name under another pairing id, and the name itself, do not
	// own the rule that has an id.
	for _, who := range []string{"pair-2", "Claude"} {
		if err := h.s.RemoveAsked("prod", "new.example.com", who); !errors.Is(err, rules.ErrNoRule) {
			t.Fatalf("%s removed a rule of pair-1: %v", who, err)
		}
	}
	// The record without an id is matched by its name, not by an id.
	if err := h.s.RemoveAsked("prod", "old.example.com", "pair-1"); !errors.Is(err, rules.ErrNoRule) {
		t.Fatalf("an id removed a rule recorded by name: %v", err)
	}
	if err := h.s.RemoveAsked("prod", "old.example.com", "Claude"); err != nil {
		t.Fatal(err)
	}
	if err := h.s.RemoveAsked("prod", "new.example.com", "pair-1"); err != nil {
		t.Fatal(err)
	}
	got := h.kinds(t, rules.EventDelete)
	if len(got) != 2 {
		t.Fatalf("%d delete entries", len(got))
	}
	byHost := map[string]audit.Entry{}
	for _, e := range got {
		byHost[e.Fields["host"]] = e
	}
	if e := byHost["new.example.com:443"]; e.Fields["app"] != "Claude" || e.Fields["pair"] != "pair-1" {
		t.Fatalf("delete entry %+v", e.Fields)
	}
	if e := byHost["old.example.com:443"]; e.Fields["app"] != "Claude" || e.Fields["pair"] != "" {
		t.Fatalf("delete entry %+v", e.Fields)
	}
}
