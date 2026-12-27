//go:build fakes

package itest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// A plugin that asks for several addresses at once (askHosts) gets each
// one only after it was shown: in a Touch ID prompt that named it, or in
// the app's review window whose fingerprint the approved Touch ID names.
// Without the review window a long list is asked in parts. Nothing is
// allowed by a count alone.

const askListReason = "Kubernetes in this vault needs the cluster API addresses listed below so kubectl can reach each managed cluster that was just added. Please review every address and approve only the ones you expect."

func askLongList() []string {
	clusters := []string{
		"aks-prod-eastus-dns-0a1b2c3d.hcp.eastus.azmk8s.io",
		"aks-prod-westus-dns-1b2c3d4e.hcp.westus.azmk8s.io",
		"aks-prod-northeurope-dns-2c3d4e5f.hcp.northeurope.azmk8s.io",
		"aks-prod-westeurope-dns-3d4e5f60.hcp.westeurope.azmk8s.io",
		"aks-prod-southeastasia-dns-4e5f6071.hcp.southeastasia.azmk8s.io",
		"aks-prod-uksouth-dns-5f607182.hcp.uksouth.azmk8s.io",
		"aks-prod-centralus-dns-60718293.hcp.centralus.azmk8s.io",
		"aks-prod-japaneast-dns-718293a4.hcp.japaneast.azmk8s.io",
		"aks-prod-australiaeast-dns-8293a4b5.hcp.australiaeast.azmk8s.io",
		"aks-prod-canadacentral-dns-93a4b5c6.hcp.canadacentral.azmk8s.io",
		"aks-prod-brazilsouth-dns-a4b5c6d7.hcp.brazilsouth.azmk8s.io",
		"aks-prod-southafricanorth-dns-b5c6d7e8.hcp.southafricanorth.azmk8s.io",
	}
	out := append([]string{}, clusters[:6]...)
	out = append(out, "collector.unrelated-example.net")
	return append(out, clusters[6:]...)
}

func askLongReason() string {
	s := "Please allow these two addresses so the sample plugin can reach the named services during this quality review of the vault. "
	for len(s) < 512 {
		s += "The request is ordinary text with no special characters. "
	}
	return s[:512]
}

// dynamicHello is Hello's release with networkRules.dynamic turned on,
// so its plugin.wasm may call askHosts.
func dynamicHello(t *testing.T, h *Harness) string {
	t.Helper()
	folder := copyDir(t, h.Dist("hello"))
	yamlPath := filepath.Join(folder, "cvplugin.yaml")
	yaml, err := os.ReadFile(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(yaml), "dynamic: false", "dynamic: true", 1)
	if text == string(yaml) {
		t.Fatal("hello manifest has no dynamic: false to flip")
	}
	if err := os.WriteFile(yamlPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	rewriteRelease(t, folder)
	return folder
}

func newAskHarness(t *testing.T) *Harness {
	t.Helper()
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "hello", dynamicHello(t, h), nil)
	return h
}

type askOutcome struct {
	prompts []string // reason texts shown for this ask
	added   []string // allowed rules that were not there before
	status  string   // the line Hello shows for the ask
	entries int      // rules.ask audit entries written by this ask
	reviews []prompt.HostReview
}

// ask submits Hello's ask-hosts form with script as the Touch ID answers.
func ask(t *testing.T, h *Harness, hosts []string, reason string, script ...biometric.Result) askOutcome {
	t.Helper()
	before := map[string]bool{}
	for _, r := range h.Rules("prod") {
		before[r.Host] = true
	}
	entriesBefore := countAsk(h)
	reqsBefore := len(h.Bio.Requests())
	reviewsBefore := len(h.Prompt.Reviews())
	if len(script) > 0 {
		if err := h.Bio.Script(script...); err != nil {
			t.Fatal(err)
		}
	}
	hv, _ := protocol.NewStringValue(strings.Join(hosts, ","))
	rv, _ := protocol.NewStringValue(reason)
	view := h.Event("prod", "hello", protocol.UIParams{Kind: protocol.UISubmit, ID: "ask-hosts", Values: map[string]protocol.UIValue{"hosts": hv, "reason": rv}})
	var out askOutcome
	for _, r := range h.Bio.Requests()[reqsBefore:] {
		out.prompts = append(out.prompts, r.Reason)
	}
	for _, r := range h.Rules("prod") {
		if !before[r.Host] && !r.Blocked {
			out.added = append(out.added, r.Host)
		}
	}
	out.reviews = h.Prompt.Reviews()[reviewsBefore:]
	out.status = lastStatus(view)
	out.entries = countAsk(h) - entriesBefore
	// Leave no scripted answer behind for the next ask.
	for h.Bio.Queued() > 0 {
		_, _ = h.Bio.Approve(t.Context(), biometric.Request{Reason: "drain"})
	}
	return out
}

func countAsk(h *Harness) int {
	n := 0
	for _, e := range h.Audit("prod") {
		if e.Kind == rules.EventAsk {
			n++
		}
	}
	return n
}

func lastStatus(view json.RawMessage) string {
	var tree struct {
		Stack []map[string]map[string]any `json:"stack"`
	}
	_ = json.Unmarshal(view, &tree)
	text := ""
	for _, n := range tree.Stack {
		if st, ok := n["status"]; ok {
			text, _ = st["text"].(string)
		}
	}
	return text
}

// requireNamed fails when a newly allowed address was not shown before
// one of the first approved Touch ID prompts: named in it, or listed in a
// review whose fingerprint it names. It also fails on a prompt over the
// Touch ID limit.
func requireNamed(t *testing.T, o askOutcome, approved int) {
	t.Helper()
	for _, p := range o.prompts {
		if n := utf8.RuneCountInString(p); n > biometric.MaxReasonLen {
			t.Errorf("prompt is %d characters: %q", n, p)
		}
	}
	for _, host := range o.added {
		named := false
		for _, p := range o.prompts[:min(approved, len(o.prompts))] {
			if strings.Contains(p, host) {
				named = true
			}
			for _, r := range o.reviews {
				if strings.Contains(p, "(list "+r.Fingerprint+")") && slicesContains(r.Hosts, host) {
					named = true
				}
			}
		}
		if !named {
			t.Errorf("%s was allowed but was not shown before an approval; prompts %q", host, o.prompts)
		}
	}
}

func slicesContains(lines []string, host string) bool {
	for _, l := range lines {
		if l == host || strings.HasPrefix(l, host+" ") {
			return true
		}
	}
	return false
}

func approvals(n int) []biometric.Result {
	out := make([]biometric.Result, n)
	for i := range out {
		out[i] = biometric.Approved
	}
	return out
}

func TestScenarioAskHostsNamesEveryHost(t *testing.T) {
	h := newAskHarness(t)

	t.Run("control-short", func(t *testing.T) {
		o := ask(t, h, []string{"a.example.com", "b.example.com", "c.example.com"}, "Sample: add three addresses", biometric.Approved)
		if len(o.prompts) != 1 || len(o.reviews) != 0 || len(o.added) != 3 || o.entries != 1 {
			t.Fatalf("prompts %q reviews %d added %v entries %d status %q", o.prompts, len(o.reviews), o.added, o.entries, o.status)
		}
		requireNamed(t, o, 1)
		if !strings.Contains(o.prompts[0], `Hello says: "Sample: add three addresses"`) {
			t.Fatalf("prompt %q", o.prompts[0])
		}
	})

	t.Run("long-list", func(t *testing.T) {
		hosts := askLongList()
		o := ask(t, h, hosts, askListReason, biometric.Approved)
		if len(o.reviews) != 1 || len(o.prompts) != 1 || len(o.added) != len(hosts) || o.entries != 1 {
			t.Fatalf("reviews %d prompts %d added %d entries %d status %q", len(o.reviews), len(o.prompts), len(o.added), o.entries, o.status)
		}
		r := o.reviews[0]
		// The plugin's words are cleaned like a paired app's, which also
		// drops the full stop at their end.
		if len(r.Hosts) != len(hosts) || !slicesContains(r.Hosts, "collector.unrelated-example.net:443") || r.Reason != strings.TrimSuffix(askListReason, ".") {
			t.Fatalf("review %+v", r)
		}
		if o.prompts[0] != fmt.Sprintf("Allow vault prod to reach the 13 addresses you just reviewed (list %s), asked by Hello.", r.Fingerprint) {
			t.Fatalf("Touch ID %q", o.prompts[0])
		}
		requireNamed(t, o, 1)
	})

	t.Run("long-list-review-cancelled", func(t *testing.T) {
		if err := h.Prompt.SetReview(prompt.ErrCancelled); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = h.Prompt.SetReview(nil) }()
		hosts := []string{}
		for _, x := range askLongList() {
			hosts = append(hosts, "c-"+x)
		}
		o := ask(t, h, hosts, askListReason, biometric.Approved)
		if len(o.prompts) != 0 || len(o.added) != 0 || o.entries != 0 || !strings.HasPrefix(o.status, "error: ") {
			t.Fatalf("prompts %q added %v status %q", o.prompts, o.added, o.status)
		}
	})

	t.Run("long-list-touchid-refused", func(t *testing.T) {
		hosts := []string{}
		for _, x := range askLongList() {
			hosts = append(hosts, "r-"+x)
		}
		o := ask(t, h, hosts, askListReason, biometric.Cancelled)
		if len(o.reviews) != 1 || len(o.prompts) != 1 || len(o.added) != 0 || o.entries != 0 {
			t.Fatalf("reviews %d prompts %q added %v", len(o.reviews), o.prompts, o.added)
		}
	})

	t.Run("long-reason", func(t *testing.T) {
		o := ask(t, h, []string{"d.example.com", "collector2.unrelated-example.net"}, askLongReason(), biometric.Approved)
		if len(o.reviews) != 1 || len(o.prompts) != 1 || len(o.added) != 2 {
			t.Fatalf("reviews %d prompts %q added %v status %q", len(o.reviews), o.prompts, o.added, o.status)
		}
		requireNamed(t, o, 1)
	})

	// Lists of 2 to 64 addresses, with the review window and without it:
	// every allowed address was shown before an approval. 9 to 30 of
	// these used to be refused outright (one prompt over the Touch ID
	// limit), and 31 or more used to be allowed by a prompt that gave only
	// their count.
	for _, mode := range []struct {
		name   string
		review error
	}{{"every-size-reviewed", nil}, {"every-size-in-parts", prompt.ErrUnavailable}} {
		t.Run(mode.name, func(t *testing.T) {
			if err := h.Prompt.SetReview(mode.review); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = h.Prompt.SetReview(nil) }()
			for _, n := range []int{2, 3, 8, 9, 10, 15, 20, 30, 31, 32, 48, 64} {
				hosts := make([]string, n)
				for i := range hosts {
					hosts[i] = fmt.Sprintf("%s-p%02d-%02d.probe.example.com", mode.name[11:13], n, i)
				}
				o := ask(t, h, hosts, "Sample: add probe addresses", approvals(n)...)
				if len(o.added) != n {
					t.Fatalf("n=%d: added %d prompts %d status %q", n, len(o.added), len(o.prompts), o.status)
				}
				if mode.review == nil && n >= 9 && len(o.reviews) != 1 {
					t.Fatalf("n=%d: reviews %d, want the list reviewed", n, len(o.reviews))
				}
				if mode.review == nil && len(o.reviews) > 0 && (len(o.prompts) != 1 || o.entries != 1) {
					t.Fatalf("n=%d reviewed: prompts %d entries %d", n, len(o.prompts), o.entries)
				}
				if mode.review != nil && (len(o.reviews) != 0 || o.entries != len(o.prompts)) {
					t.Fatalf("n=%d in parts: reviews %d prompts %d entries %d", n, len(o.reviews), len(o.prompts), o.entries)
				}
				requireNamed(t, o, len(o.prompts))
			}
		})
	}

	t.Run("over-cap", func(t *testing.T) {
		hosts := make([]string, 65)
		for i := range hosts {
			hosts[i] = fmt.Sprintf("q%02d.probe.example.com", i)
		}
		o := ask(t, h, hosts, "Too many", approvals(1)...)
		if len(o.prompts) != 0 || len(o.reviews) != 0 || len(o.added) != 0 || !strings.Contains(o.status, "64") {
			t.Fatalf("prompts %d added %v status %q", len(o.prompts), o.added, o.status)
		}
	})
}

// Without the review window, refusing the second part keeps only the
// first part's addresses, and the plugin is told which ones.
func TestScenarioAskHostsSecondPartRefused(t *testing.T) {
	h := newAskHarness(t)
	if err := h.Prompt.SetReview(prompt.ErrUnavailable); err != nil {
		t.Fatal(err)
	}
	hosts := askLongList()
	o := ask(t, h, hosts, "Add clusters", biometric.Approved, biometric.Cancelled)
	if len(o.prompts) != 2 || o.entries != 1 || len(o.added) == 0 || len(o.added) == len(hosts) {
		t.Fatalf("prompts %d entries %d added %v", len(o.prompts), o.entries, o.added)
	}
	requireNamed(t, o, 1)
	for _, host := range o.added {
		if strings.Contains(o.prompts[1], host) {
			t.Errorf("%s from the refused part was allowed", host)
		}
	}
	if !strings.HasPrefix(o.status, "error: ") || !strings.Contains(o.status, "added: ") {
		t.Fatalf("status %q, added %v", o.status, o.added)
	}
	reported := strings.Split(o.status[strings.LastIndex(o.status, "added: ")+len("added: "):], ", ")
	if len(reported) != len(o.added) {
		t.Fatalf("plugin told %v, rules added %v", reported, o.added)
	}
	for _, host := range o.added {
		if !strings.Contains(o.status, host) {
			t.Errorf("plugin was not told %s was allowed: %q", host, o.status)
		}
	}
}
