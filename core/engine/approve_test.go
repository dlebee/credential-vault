package engine

import "testing"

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
