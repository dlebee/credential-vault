//go:build darwin && cgo

package prompt

import "testing"

func TestSearchFinds(t *testing.T) {
	const text = "Société Générale (prod)\nShared Vault"
	for query, want := range map[string]bool{
		"":                   true,
		"  ":                 true,
		"soc":                true,
		"SOCIETE":            true,
		"générale société":   true,
		"generale  societe ": true,
		"rale":               true, // anywhere in a word
		"vault prod":         true, // in the item's and the vault's name
		"prod)":              true,
		"prod staging":       false, // every word has to be there
		"societegenerale":    false,
		"xyz":                false,
	} {
		if searchFinds(query, text) != want {
			t.Errorf("searchFinds(%q) = %v", query, !want)
		}
	}
}
