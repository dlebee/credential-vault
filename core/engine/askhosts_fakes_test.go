//go:build fakes

package engine_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// dynamicHelloHarness installs Hello with networkRules.dynamic on, so
// its plugin.wasm may call askHosts.
func dynamicHelloHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.createAndUnlock()
	dir := rewriteManifest(t, h.dist, func(s string) string {
		return strings.Replace(s, "dynamic: false", "dynamic: true", 1)
	})
	if err := h.installHello(dir); err != nil {
		t.Fatal(err)
	}
	return h
}

// askHostsEvent submits Hello's ask-hosts form and returns the line Hello
// shows for the result and the Touch ID texts shown.
func askHostsEvent(t *testing.T, h *harness, hosts []string, reason string) (string, []string) {
	t.Helper()
	before := len(h.bio.Requests())
	hv, _ := protocol.NewStringValue(strings.Join(hosts, ","))
	rv, _ := protocol.NewStringValue(reason)
	view, err := h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{
		Kind: protocol.UISubmit, ID: "ask-hosts",
		Values: map[string]protocol.UIValue{"hosts": hv, "reason": rv},
	})
	if err != nil {
		t.Fatal(err)
	}
	var tree struct {
		Stack []map[string]map[string]any `json:"stack"`
	}
	if err := json.Unmarshal(view, &tree); err != nil {
		t.Fatal(err)
	}
	status := ""
	for _, n := range tree.Stack {
		if st, ok := n["status"]; ok {
			status, _ = st["text"].(string)
		}
	}
	var prompts []string
	for _, r := range h.bio.Requests()[before:] {
		prompts = append(prompts, r.Reason)
	}
	return status, prompts
}

func askedHosts(t *testing.T, h *harness) map[string]bool {
	t.Helper()
	list, err := h.eng.Rules("prod")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, r := range list {
		if string(r.Kind) == "asked" {
			out[r.Host] = true
		}
	}
	return out
}

// Three addresses: one prompt naming all three, and all three become
// rules of the vault.
func TestAskHostsShortList(t *testing.T) {
	h := dynamicHelloHarness(t)
	h.approve(1)
	status, prompts := askHostsEvent(t, h, []string{"example.com", "b.example.com", "c.example.com"}, "Sample: add three addresses")
	if len(prompts) != 1 {
		t.Fatalf("prompts %q", prompts)
	}
	for _, host := range []string{"example.com:443", "b.example.com:443", "c.example.com:443"} {
		if !strings.Contains(prompts[0], host) || !strings.Contains(status, host) {
			t.Fatalf("%s: prompt %q status %q", host, prompts[0], status)
		}
	}
	if !strings.HasPrefix(status, "added: ") {
		t.Fatalf("status %q", status)
	}
	if got := askedHosts(t, h); len(got) != 3 || !got["example.com:443"] {
		t.Fatalf("rules %v", got)
	}
}

func thirteenHosts() []string {
	var hosts []string
	for i := 0; i < 12; i++ {
		if i == 6 {
			hosts = append(hosts, "collector.unrelated-example.net")
		}
		hosts = append(hosts, fmt.Sprintf("aks-prod-region%02d-dns-%08x.hcp.region%02d.azmk8s.io", i, 0x0a1b2c3d+i, i))
	}
	return hosts
}

// Thirteen long addresses: the app's review window lists all of them
// with the plugin's words and a fingerprint, then one Touch ID names the
// count and the same fingerprint, and all thirteen are added.
func TestAskHostsLongListReviewed(t *testing.T) {
	h := dynamicHelloHarness(t)
	hosts := thirteenHosts()
	h.approve(1)
	status, prompts := askHostsEvent(t, h, hosts, "Add 13 clusters")
	reviews := h.prompt.Reviews()
	if len(reviews) != 1 || len(prompts) != 1 {
		t.Fatalf("reviews %d prompts %q", len(reviews), prompts)
	}
	r := reviews[0]
	shown := strings.Join(r.Hosts, "\n")
	for _, host := range hosts {
		if !strings.Contains(shown, host+":443") {
			t.Errorf("%s not in the review", host)
		}
	}
	if r.Plugin != "Hello" || r.Vault != "prod" || r.Reason != "Add 13 clusters" {
		t.Fatalf("review %+v", r)
	}
	want := fmt.Sprintf("Allow vault prod to reach the 13 addresses you just reviewed (list %s), asked by Hello.", r.Fingerprint)
	if prompts[0] != want {
		t.Fatalf("Touch ID %q, want %q", prompts[0], want)
	}
	if got := askedHosts(t, h); len(got) != 13 || !got["collector.unrelated-example.net:443"] {
		t.Fatalf("rules %v", got)
	}
	if !strings.HasPrefix(status, "added: ") {
		t.Fatalf("status %q", status)
	}
	entries, err := h.eng.Audit("prod", audit.Filter{Kind: "rules.ask"})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Fields["list"] != r.Fingerprint || strings.Count(entries[0].Fields["host"], ":443") != 13 {
		t.Fatalf("audit %+v", entries)
	}
}

// Cancel in the review window adds nothing and asks no Touch ID.
func TestAskHostsReviewCancelled(t *testing.T) {
	h := dynamicHelloHarness(t)
	if err := h.prompt.SetReview(prompt.ErrCancelled); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	status, prompts := askHostsEvent(t, h, thirteenHosts(), "Add 13 clusters")
	if len(prompts) != 0 || h.bio.Queued() != 1 || len(askedHosts(t, h)) != 0 || !strings.HasPrefix(status, "error: ") {
		t.Fatalf("prompts %q queued %d status %q", prompts, h.bio.Queued(), status)
	}
}

// Without the review window, the list is asked in parts, each naming its
// own addresses within the Touch ID limit. Refusing the third part keeps
// the first two parts' addresses, and the plugin is told exactly those.
func TestAskHostsLongListParts(t *testing.T) {
	h := dynamicHelloHarness(t)
	if err := h.prompt.SetReview(prompt.ErrUnavailable); err != nil {
		t.Fatal(err)
	}
	hosts := thirteenHosts()
	if err := h.bio.Script(biometric.Approved, biometric.Approved, biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	status, prompts := askHostsEvent(t, h, hosts, "Add 13 clusters")
	if len(prompts) != 3 {
		t.Fatalf("prompts %d: %q", len(prompts), prompts)
	}
	got := askedHosts(t, h)
	for _, p := range prompts {
		if n := utf8.RuneCountInString(p); n > biometric.MaxReasonLen {
			t.Errorf("prompt %d characters", n)
		}
	}
	for host := range got {
		if !strings.Contains(prompts[0], host) && !strings.Contains(prompts[1], host) {
			t.Errorf("%s allowed without an approved prompt naming it", host)
		}
		if !strings.Contains(status, host) {
			t.Errorf("plugin not told %s was allowed: %q", host, status)
		}
	}
	for _, host := range hosts {
		if strings.Contains(prompts[2], host+":443") && got[host+":443"] {
			t.Errorf("%s from the refused part was allowed", host)
		}
	}
	if len(got) == 0 || len(got) == len(hosts) || !strings.HasPrefix(status, "error: only ") {
		t.Fatalf("allowed %v status %q", got, status)
	}
	entries, err := h.eng.Audit("prod", audit.Filter{Kind: "rules.ask"})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("rules.ask entries %d, want one per approved part", len(entries))
	}
}
