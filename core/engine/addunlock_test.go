package engine

import "testing"

// A method is only registered when it can then join the rule: the simple
// rule (any one method, one slot) in the rule format. Anything else is
// refused before a security key is touched or a passkey is created.
func TestSimpleRuleGatesAddingAMethod(t *testing.T) {
	cases := []struct {
		name string
		st   UnlockSettings
		want bool
	}{
		{"any one of one slot", UnlockSettings{RuleFormat: true, K: 1, Slots: [][]string{{"touchid"}}}, true},
		{"any one, with a spare", UnlockSettings{RuleFormat: true, K: 1, Slots: [][]string{{"touchid", "fido2"}}}, true},
		{"not moved to the rule format", UnlockSettings{RuleFormat: false, K: 1, Slots: [][]string{{"touchid"}}}, false},
		{"two of two slots", UnlockSettings{RuleFormat: true, K: 2, Slots: [][]string{{"touchid"}, {"fido2"}}}, false},
		{"one of two slots", UnlockSettings{RuleFormat: true, K: 1, Slots: [][]string{{"touchid"}, {"fido2"}}}, false},
		{"no slots", UnlockSettings{RuleFormat: true, K: 1}, false},
	}
	for _, c := range cases {
		if got := simpleRule(c.st); got != c.want {
			t.Errorf("%s: simpleRule = %v, want %v", c.name, got, c.want)
		}
	}
}
