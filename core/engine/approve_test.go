package engine

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/loginbox"
)

// A sentence names a vault only with exactly its name: "vault prod2", or
// "vault prod-old", does not name vault "prod".
func TestNamesVault(t *testing.T) {
	for _, tt := range []struct {
		reason, vault string
		want          bool
	}{
		{"Destroy vault prod", "prod", true},
		{"Add Hello 1.0.0 to vault prod from a folder", "prod", true},
		{"Remove Hello from vault prod.", "prod", true},
		{"Vault prod: do it", "prod", true},
		{"Vault prod2: do it", "prod", false},
		{"Destroy vault prod2", "prod", false},
		{"Destroy vault prod-old", "prod", false},
		{"Destroy vault prod_old", "prod", false},
		{"Destroy vault production", "prod", false},
		{"Destroy vault prod2, then vault prod", "prod", true},
		{"Empty the bankvault prod", "prod", false},
		{"Destroy vault", "prod", false},
		{"", "prod", false},
	} {
		if got := namesVault(tt.reason, tt.vault); got != tt.want {
			t.Errorf("namesVault(%q, %q) = %v, want %v", tt.reason, tt.vault, got, tt.want)
		}
	}
}

// The approval of an update whose installed copy was changed on disk says
// so, before the counts, which then cover everything the release asks for.
func TestUpdateApprovalSaysTheInstalledCopyWasChanged(t *testing.T) {
	plan := installer.InstallPlan{ID: "hello", Name: "Hello", Vault: "prod", Version: "0.2.0", Replaces: "0.1.0", NewHosts: 2, NewTools: 1}
	if got, want := installText(plan, installer.Choices{}), "Update Hello in vault prod from 0.1.0 to 0.2.0: 2 new addresses, 1 new tool"; got != want {
		t.Fatalf("approval says %q, want %q", got, want)
	}
	plan.InstalledChanged = true
	want := "Update Hello in vault prod from 0.1.0 to 0.2.0: the installed copy was changed on " + device.This + ", 2 new addresses, 1 new tool"
	if got := installText(plan, installer.Choices{}); got != want {
		t.Fatalf("approval says %q, want %q", got, want)
	}
}

// The approval of an update names the addresses it adds, up to three, and
// says how many more there are. The names are the release's own words and
// are cleaned like a plugin's name.
func TestUpdateApprovalNamesNewAddresses(t *testing.T) {
	plan := installer.InstallPlan{ID: "hello", Name: "Hello", Vault: "prod", Version: "0.2.0", Replaces: "0.1.0"}
	for _, tt := range []struct {
		names []string
		tools int
		want  string
	}{
		{nil, 0, ""},
		{nil, 1, ": 1 new tool"},
		{[]string{"api.github.com:443"}, 0, ": new address api.github.com:443"},
		{[]string{"a.example:443", "b.example:443"}, 1, ": new addresses a.example:443, b.example:443, 1 new tool"},
		{[]string{"a.example:443", "b.example:443", "c.example:443"}, 0, ": new addresses a.example:443, b.example:443, c.example:443"},
		{[]string{"a.example:443", "b.example:443", "c.example:443", "d.example:443", "e.example:443"}, 2, ": new addresses a.example:443, b.example:443, c.example:443 and 2 more, 2 new tools"},
		{[]string{"evil\u202e.example:443\n, 5 new tools"}, 0, ": new address evil.example:443 , 5 new tools"},
	} {
		plan.NewHostNames, plan.NewHosts, plan.NewTools = tt.names, len(tt.names), tt.tools
		want := "Update Hello in vault prod from 0.1.0 to 0.2.0" + tt.want
		if got := installText(plan, installer.Choices{}); got != want {
			t.Errorf("%v: approval says %q, want %q", tt.names, got, want)
		}
	}
}

// The approval of an update says, after the addresses and tools it adds,
// that there is more: programs, files, channels, tools from another source
// and the right to ask for addresses. One that adds nothing says nothing.
func TestUpdateApprovalSaysThereIsMore(t *testing.T) {
	plan := installer.InstallPlan{ID: "kubernetes", Name: "Kubernetes", Vault: "prod", Version: "0.4.0", Replaces: "0.3.0"}
	const base = "Update Kubernetes in vault prod from 0.3.0 to 0.4.0"
	if got := installText(plan, installer.Choices{}); got != base {
		t.Fatalf("approval says %q, want %q", got, base)
	}
	plan.Diff = installer.UpdateDiff{NewDaemons: []string{"relay"}, NewExports: []string{"a", "b"}}
	want := base + ". It also adds 1 program in the vault and 2 files on " + device.This
	if got := installText(plan, installer.Choices{}); got != want {
		t.Fatalf("approval says %q, want %q", got, want)
	}
	plan.NewHosts, plan.NewHostNames = 1, []string{"a.example:443"}
	want = base + ": new address a.example:443. It also adds 1 program in the vault and 2 files on " + device.This
	if got := installText(plan, installer.Choices{}); got != want {
		t.Fatalf("approval says %q, want %q", got, want)
	}
}

// Long addresses do not push the counts out of the approval, nor make it
// longer than an approval may be: fewer addresses are named instead.
func TestUpdateApprovalFits(t *testing.T) {
	plan := installer.InstallPlan{ID: "hello", Name: strings.Repeat("n", 80), Vault: strings.Repeat("v", 32), Version: "0.2.0", Replaces: "0.1.0", InstalledChanged: true}
	for _, c := range "abcd" {
		plan.NewHostNames = append(plan.NewHostNames, strings.Repeat(string(c), 60)+".example:443")
	}
	plan.NewHosts = len(plan.NewHostNames)
	plan.Diff = installer.UpdateDiff{NewDaemons: []string{"relay"}}
	got := installText(plan, installer.Choices{})
	if n := utf8.RuneCountInString(got); n > biometric.MaxReasonLen {
		t.Fatalf("%d characters: %q", n, got)
	}
	if !strings.Contains(got, "4 new addresses") && !strings.Contains(got, "more") || !strings.HasSuffix(got, ". It also adds 1 program in the vault") {
		t.Fatalf("approval says %q", got)
	}
}

// An update that adds one of every kind says each in its approval. When
// the sentence would be longer than an approval may be, the address is
// counted, not named, and the counts are said in fewer words: none is
// left out.
func TestUpdateApprovalCountsEveryKind(t *testing.T) {
	plan := installer.InstallPlan{ID: "kubernetes", Name: "Kubernetes", Vault: "prod", Version: "0.4.0", Replaces: "0.3.1",
		NewHosts: 1, NewHostNames: []string{"a.example:443"}, NewTools: 1}
	plan.Diff = installer.UpdateDiff{NewDaemons: []string{"a"}, NewExports: []string{"b"}, NewChannels: []string{"a/c"},
		OpenedChannels: []string{"d/e"}, NewRuntimes: []string{"shell"}, NewAccepts: []string{"f"}, NewProvides: []string{"g"}}
	got := installText(plan, installer.Choices{})
	want := "Update Kubernetes in vault prod from 0.3.1 to 0.4.0: new address a.example:443, 1 new tool. It also adds 1 program in the vault, 1 file on " + device.This +
		", 1 local port or socket, 1 runtime and 2 calls between plugins and makes 1 local port or socket easier to reach"
	if got != want {
		t.Fatalf("approval says %q, want %q", got, want)
	}
	plan.Diff.NewSources, plan.Diff.DynamicOn = []installer.ToolSource{{Name: "h"}}, true
	got = installText(plan, installer.Choices{})
	want = "Update Kubernetes in vault prod from 0.3.1 to 0.4.0: 1 new address, 1 new tool. Also new: 1 program, 1 file, 1 port or socket, 1 runtime, " +
		"2 calls between plugins, 1 port or socket easier to reach, 1 tool from another source, more addresses later"
	if got != want {
		t.Fatalf("approval says %q, want %q", got, want)
	}
	if n := utf8.RuneCountInString(got); n > biometric.MaxReasonLen {
		t.Fatalf("%d characters", n)
	}
}

// Whatever a plugin is called, the box takes its title and label, and both
// keep the id.
func TestLoginBoxTitleAndLabelKeepTheID(t *testing.T) {
	long := strings.Repeat("long name ", 9)
	for _, c := range []struct{ name, id, title, label string }{
		{"DigitalOcean", "digitalocean", "DigitalOcean", "DigitalOcean"},
		{"GitHub CLI", "evil", "“GitHub CLI” (evil)", "GitHub CLI - evil"},
		{long, "evil", pluginLabel(long, "evil"), "long name long name long name lon - evil"},
		{"GitHub CLI", strings.Repeat("x", 200), strings.Repeat("x", 59) + "…", strings.Repeat("x", loginbox.MaxLabelLen)},
	} {
		title, label := boxTitle(c.name, c.id), boxTokenLabel(c.name, c.id)
		if title != c.title || label != c.label {
			t.Errorf("%q (%s): title %q, label %q", c.name, c.id, title, label)
		}
		req := loginbox.TokenRequest{URL: "https://example.com/", Title: title, Label: label, Key: strings.Repeat("A", 43) + "="}
		if err := req.Validate(); err != nil {
			t.Errorf("%q (%s): %v", c.name, c.id, err)
		}
	}
}

// One approval of several updates names each and says what they add
// together. When that is too long, names go before counts.
func TestUpdateAllApproval(t *testing.T) {
	plan := func(id string) installer.InstallPlan {
		return installer.InstallPlan{ID: id, Vault: "prod", Version: "0.2.0", Replaces: "0.1.0"}
	}
	a, b := plan("git"), plan("linode")
	if got, want := updateAllText([]installer.InstallPlan{a, b}), "Update 2 plugins in vault prod: git 0.2.0, linode 0.2.0"; got != want {
		t.Errorf("approval says %q, want %q", got, want)
	}
	if got, want := updateAllText([]installer.InstallPlan{a}), installText(a, installer.Choices{}); got != want {
		t.Errorf("approval says %q, want %q", got, want)
	}
	a.NewHosts, a.NewHostNames, a.NewTools = 1, []string{"a.example:443"}, 1
	b.NewTools, b.InstalledChanged = 1, true
	a.Diff, b.Diff = installer.UpdateDiff{NewDaemons: []string{"relay"}}, installer.UpdateDiff{NewDaemons: []string{"relay"}, DynamicOn: true}
	want := "Update 2 plugins in vault prod: git 0.2.0, linode 0.2.0. Together: 1 installed copy was changed on " + device.This +
		", new address a.example:443, 2 new tools. It also adds 2 programs in the vault and may ask for more addresses later"
	if got := updateAllText([]installer.InstallPlan{a, b}); got != want {
		t.Errorf("approval says %q, want %q", got, want)
	}
	var many []installer.InstallPlan
	for i := range 40 {
		p := a
		p.ID = strings.Repeat("p", 30) + strconv.Itoa(i)
		many = append(many, p)
		got := updateAllText(many)
		if n := utf8.RuneCountInString(got); n > biometric.MaxReasonLen {
			t.Fatalf("%d updates: %d characters: %q", i+1, n, got)
		}
		if i > 0 && (!strings.Contains(got, strconv.Itoa(i+1)+" new tools") || !strings.Contains(got, strconv.Itoa(i+1)+" programs")) {
			t.Fatalf("a count is missing: %q", got)
		}
	}
}
