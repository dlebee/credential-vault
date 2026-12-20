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

// Thirteen long addresses with an unrelated one among them: several
// prompts, each naming its own addresses within the Touch ID limit.
// Refusing the third part keeps the first two parts' addresses, and the
// plugin is told exactly those.
func TestAskHostsLongListParts(t *testing.T) {
	h := dynamicHelloHarness(t)
	var hosts []string
	for i := 0; i < 12; i++ {
		if i == 6 {
			hosts = append(hosts, "collector.unrelated-example.net")
		}
		hosts = append(hosts, fmt.Sprintf("aks-prod-region%02d-dns-%08x.hcp.region%02d.azmk8s.io", i, 0x0a1b2c3d+i, i))
	}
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
