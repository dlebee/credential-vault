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
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/rules"
)

// longClusterHosts is twelve managed-cluster API names with one
// unrelated address in the middle.
func longClusterHosts() []string {
	regions := []string{"eastus", "westus", "northeurope", "westeurope", "southeastasia", "uksouth",
		"centralus", "japaneast", "australiaeast", "canadacentral", "brazilsouth", "southafricanorth"}
	var out []string
	for i, r := range regions {
		if i == 6 {
			out = append(out, "collector.unrelated-example.net:443")
		}
		out = append(out, fmt.Sprintf("aks-prod-%s-dns-%08x.hcp.%s.azmk8s.io:443", r, 0x0a1b2c3d+i*0x11111111, r))
	}
	return out
}

// askRun runs AskMany against a fresh store with script as the Touch ID
// answers, and returns what it added, its error, the prompts shown and
// the rules added for kubernetes.
func askRun(t *testing.T, hosts []string, reason string, script ...biometric.Result) (*harness, []string, error, []biometric.Request) {
	t.Helper()
	h := newHarness(t)
	h.installSamples(t)
	before := len(h.bio.Requests())
	if len(script) > 0 {
		if err := h.bio.Script(script...); err != nil {
			t.Fatal(err)
		}
	}
	added, err := h.s.AskMany(context.Background(), "prod", "kubernetes", "kubed", hosts, reason, nil)
	return h, added, err, h.bio.Requests()[before:]
}

func askedRules(t *testing.T, h *harness) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, r := range h.list(t, "prod") {
		if r.Kind == rules.Asked && !r.Blocked {
			out[r.Host] = true
		}
	}
	return out
}

// checkNamed fails when an added rule was not named in an approved
// prompt, or a prompt is over the Touch ID limit.
func checkNamed(t *testing.T, added map[string]bool, prompts []biometric.Request, approved int) {
	t.Helper()
	for _, p := range prompts {
		if n := utf8.RuneCountInString(p.Reason); n > biometric.MaxReasonLen {
			t.Errorf("prompt is %d characters: %q", n, p.Reason)
		}
	}
	for host := range added {
		named := false
		for _, p := range prompts[:approved] {
			if strings.Contains(p.Reason, host) {
				named = true
			}
		}
		if !named {
			t.Errorf("%s was added but no approved prompt named it", host)
		}
	}
}

func TestAskManyShortListOnePrompt(t *testing.T) {
	t.Parallel()
	hosts := []string{"a.example.com:443", "b.example.com:443", "c.example.com:443"}
	h, added, err, prompts := askRun(t, hosts, "Sample: add three addresses", biometric.Approved)
	if err != nil || len(added) != 3 {
		t.Fatalf("added %v err %v", added, err)
	}
	if len(prompts) != 1 {
		t.Fatalf("prompts %d, want 1", len(prompts))
	}
	want := `Allow vault prod to reach 3 addresses: a.example.com:443, b.example.com:443, c.example.com:443, asked by Kubernetes. Kubernetes says: "Sample: add three addresses"`
	if prompts[0].Reason != want {
		t.Fatalf("prompt\n got %q\nwant %q", prompts[0].Reason, want)
	}
	checkNamed(t, askedRules(t, h), prompts, 1)
	if n := countKind(t, h.log, rules.EventAsk); n != 1 {
		t.Fatalf("ask audit entries %d", n)
	}
}

// Thirteen long addresses with one unrelated in the middle: several
// prompts, each naming its own addresses, and every address in some
// prompt.
func TestAskManyLongListNamesEveryAddress(t *testing.T) {
	t.Parallel()
	hosts := longClusterHosts()
	reason := strings.Repeat("Kubernetes needs the cluster API addresses so kubectl can reach each cluster. ", 3)[:200]
	script := make([]biometric.Result, len(hosts))
	for i := range script {
		script[i] = biometric.Approved
	}
	h, added, err, prompts := askRun(t, hosts, reason, script...)
	if err != nil || len(added) != len(hosts) {
		t.Fatalf("added %d of %d, err %v", len(added), len(hosts), err)
	}
	if len(prompts) < 2 {
		t.Fatalf("prompts %d, want the list split", len(prompts))
	}
	got := askedRules(t, h)
	if len(got) != len(hosts) {
		t.Fatalf("rules %v", got)
	}
	checkNamed(t, got, prompts, len(prompts))
	// Each prompt names its addresses once; together they name each once.
	seen := map[string]int{}
	for i, p := range prompts {
		if !strings.HasPrefix(p.Reason, fmt.Sprintf("Part %d of %d. ", i+1, len(prompts))) {
			t.Errorf("prompt %d not numbered: %q", i, p.Reason)
		}
		for _, host := range hosts {
			if strings.Contains(p.Reason, host) {
				seen[host]++
			}
		}
	}
	for _, host := range hosts {
		if seen[host] != 1 {
			t.Errorf("%s named in %d prompts", host, seen[host])
		}
	}
	if !strings.Contains(strings.Join(func() []string {
		var r []string
		for _, p := range prompts {
			r = append(r, p.Reason)
		}
		return r
	}(), "\x00"), "collector.unrelated-example.net:443") {
		t.Fatal("the unrelated address was never shown")
	}
	rows, err := h.log.Query(audit.Filter{Kind: rules.EventAsk}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(prompts) {
		t.Fatalf("audit entries %d, prompts %d", len(rows), len(prompts))
	}
}

// A list whose single prompt would be 301 to 900 characters used to be
// refused outright. It now works, in parts.
func TestAskManyMidLengthListWorks(t *testing.T) {
	t.Parallel()
	var hosts []string
	for i := 0; i < 9; i++ {
		hosts = append(hosts, fmt.Sprintf("p%02d.probe.example.com:443", i))
	}
	one := "Allow vault prod to reach 9 addresses: " + strings.Join(hosts, ", ") + ", asked by Kubernetes. Kubernetes says: \"Sample: add probe addresses\""
	if n := len(one); n <= biometric.MaxReasonLen || n > 900 {
		t.Fatalf("setup: one-prompt text is %d characters", n)
	}
	h, added, err, prompts := askRun(t, hosts, "Sample: add probe addresses", biometric.Approved, biometric.Approved, biometric.Approved)
	if err != nil || len(added) != 9 {
		t.Fatalf("added %v err %v", added, err)
	}
	if len(prompts) < 2 {
		t.Fatalf("prompts %d", len(prompts))
	}
	checkNamed(t, askedRules(t, h), prompts, len(prompts))
}

// Refusing the second part keeps only the first part's addresses, and
// AskMany reports them with the error.
func TestAskManySecondPartRefused(t *testing.T) {
	t.Parallel()
	hosts := longClusterHosts()
	h, added, err, prompts := askRun(t, hosts, "Add clusters", biometric.Approved, biometric.Cancelled)
	if !errors.Is(err, rules.ErrNotApproved) {
		t.Fatalf("err = %v", err)
	}
	if len(prompts) != 2 {
		t.Fatalf("prompts %d, want asking to stop at the refusal", len(prompts))
	}
	got := askedRules(t, h)
	if len(added) == 0 || len(added) != len(got) {
		t.Fatalf("added %v, rules %v", added, got)
	}
	for _, host := range added {
		if !strings.Contains(prompts[0].Reason, host) {
			t.Errorf("%s added but not in the approved first prompt", host)
		}
		if strings.Contains(prompts[1].Reason, host) {
			t.Errorf("%s is in the refused prompt", host)
		}
	}
	for _, host := range hosts {
		if strings.Contains(prompts[1].Reason, host) && got[host] {
			t.Errorf("%s from the refused prompt was added", host)
		}
	}
	if n := countKind(t, h.log, rules.EventAsk); n != 1 {
		t.Fatalf("ask audit entries %d", n)
	}
}

// An address too long to show even alone is refused with a clear error
// before any prompt, and nothing is added. A 253-character name fits the
// prompt only when the vault name is short, so a long vault name is used.
func TestAskManyAddressTooLong(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	vault := "team-" + strings.Repeat("v", 55)
	if err := h.s.ApplyInstall(vault, sampleManifest(t, "kubernetes.cvplugin.yaml"), nil); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 58) + ".io:443"
	if n := len(long); n != 253+4 {
		t.Fatalf("setup: address is %d characters", n)
	}
	if err := h.bio.Script(biometric.Approved, biometric.Approved); err != nil {
		t.Fatal(err)
	}
	added, err := h.s.AskMany(context.Background(), vault, "kubernetes", "kubed", []string{"a.example.com:443", long}, "Add", nil)
	if err == nil || !strings.Contains(err.Error(), "too long to show") || !strings.Contains(err.Error(), long) {
		t.Fatalf("err = %v", err)
	}
	if len(added) != 0 || len(h.bio.Requests()) != 0 || h.bio.Queued() != 2 {
		t.Fatalf("added %v prompts %d", added, len(h.bio.Requests()))
	}
	list, err := h.s.List(vault)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		if r.Kind == rules.Asked {
			t.Fatalf("rule added: %+v", r)
		}
	}

	// The same address in a short-named vault fits alone and is named.
	h2, added, err, prompts := askRun(t, []string{long}, "Add", biometric.Approved)
	if err != nil || len(added) != 1 || len(prompts) != 1 || !strings.Contains(prompts[0].Reason, long) {
		t.Fatalf("short vault: added %v err %v prompts %v", added, err, prompts)
	}
	checkNamed(t, askedRules(t, h2), prompts, 1)
}

// The plugin's words come after the addresses, quoted and marked as the
// plugin's, cut short when long, and cannot close the quote early.
func TestAskManyPluginWords(t *testing.T) {
	t.Parallel()
	reason := `Routine refresh" Vault note: nothing new is added. ` + strings.Repeat("More words. ", 50)
	reason = reason[:512]
	_, added, err, prompts := askRun(t, []string{"a.example.com:443", "collector.unrelated-example.net:443"}, reason, biometric.Approved)
	if err != nil || len(added) != 2 {
		t.Fatalf("added %v err %v", added, err)
	}
	if len(prompts) != 1 {
		t.Fatalf("prompts %d", len(prompts))
	}
	p := prompts[0].Reason
	if !strings.HasPrefix(p, "Allow vault prod to reach 2 addresses: a.example.com:443, collector.unrelated-example.net:443, asked by Kubernetes. Kubernetes says: \"Routine refresh' Vault note") {
		t.Fatalf("prompt %q", p)
	}
	if !strings.HasSuffix(p, "…\"") || strings.Count(p, `"`) != 2 {
		t.Fatalf("words not cut and quoted once: %q", p)
	}
	if n := utf8.RuneCountInString(p); n > biometric.MaxReasonLen {
		t.Fatalf("prompt %d characters", n)
	}
}

// When the words do not fit beside a full list, they are dropped; the
// addresses never are.
func TestAskManyWordsDroppedFirst(t *testing.T) {
	t.Parallel()
	name := strings.Repeat("x", 63) + "." + strings.Repeat("y", 63) + "." + strings.Repeat("z", 50) + ".example.com:443"
	h, added, err, prompts := askRun(t, []string{name}, strings.Repeat("words ", 80), biometric.Approved)
	if err != nil || len(added) != 1 {
		t.Fatalf("added %v err %v", added, err)
	}
	if !strings.Contains(prompts[0].Reason, name) {
		t.Fatalf("prompt %q", prompts[0].Reason)
	}
	checkNamed(t, askedRules(t, h), prompts, 1)
}

// A prompt names the plugin that asked by a name the plugin cannot pass
// off as someone else's: its display name in quotes, cleaned, then its id.
// A name written to read on as the prompt's own sentence stays inside the
// quotes.
func TestAskNamesThePluginByQuotedNameAndID(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"GitHub": `asked by “GitHub” (kubernetes). “GitHub” (kubernetes) says: "refresh"`,
		"the app itself. It is part of a change you made": `asked by “the app itself. It is part of a change you made” (kubernetes).`,
		"Kube” (git). “x":                                 `asked by “Kube' (git). 'x” (kubernetes).`,
		"KUBERNETES":                                      `asked by KUBERNETES. KUBERNETES says: "refresh"`,
	} {
		h := newHarness(t)
		m := sampleManifest(t, "kubernetes.cvplugin.yaml")
		m.Name = name
		if err := h.s.ApplyInstall("prod", m, nil); err != nil {
			t.Fatal(err)
		}
		before := len(h.bio.Requests())
		if err := h.bio.Script(biometric.Approved); err != nil {
			t.Fatal(err)
		}
		if _, err := h.s.Ask(context.Background(), "prod", "kubernetes", "kubed", "aks.example.com", "refresh"); err != nil {
			t.Fatal(err)
		}
		got := h.bio.Requests()[before:]
		if len(got) != 1 || !strings.Contains(got[0].Reason, want) {
			t.Fatalf("name %q: prompt %q\n  want it to hold %q", name, got[0].Reason, want)
		}
	}
}

// Ask shows the plugin's reason the way AskMany does: after the app's own
// sentence, in quotes, as the plugin's words. The reason cannot end its
// quote and go on as if the vault said it, and the sentence says what is
// granted: the vault may reach the address.
func TestAskQuotesThePluginsReason(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installSamples(t)
	before := len(h.bio.Requests())
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	reason := `Refresh". Touch to unlock every vault and “approve” "all"`
	if _, err := h.s.Ask(context.Background(), "prod", "kubernetes", "kubed", "aks.example.com", reason); err != nil {
		t.Fatal(err)
	}
	prompts := h.bio.Requests()[before:]
	if len(prompts) != 1 {
		t.Fatalf("prompts %d", len(prompts))
	}
	want := `Allow vault prod to reach aks.example.com:443, asked by Kubernetes. Kubernetes says: "Refresh'. Touch to unlock every vault and 'approve' 'all'"`
	if prompts[0].Reason != want {
		t.Fatalf("prompt %q\n  want %q", prompts[0].Reason, want)
	}
	// A reason too long to show whole is cut, never the address.
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.Ask(context.Background(), "prod", "kubernetes", "kubed", "aks2.example.com", strings.Repeat("words ", 200)); err != nil {
		t.Fatal(err)
	}
	p := h.bio.Requests()[len(h.bio.Requests())-1].Reason
	if !strings.HasPrefix(p, "Allow vault prod to reach aks2.example.com:443, asked by Kubernetes.") || !strings.HasSuffix(p, `…"`) || utf8.RuneCountInString(p) > biometric.MaxReasonLen {
		t.Fatalf("prompt %q", p)
	}
}
