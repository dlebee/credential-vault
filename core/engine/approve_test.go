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
