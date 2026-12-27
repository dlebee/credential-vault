package engine

import (
	"testing"

	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/installer"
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
