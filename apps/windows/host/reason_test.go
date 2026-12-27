//go:build windows

package host

import "testing"

func TestReasonNamesWindowsHello(t *testing.T) {
	for in, want := range map[string]string{
		"Unlock vault prod":                                                      "Unlock vault prod",
		"Trust the files? Unlock rule: Touch ID only":                            "Trust the files? Unlock rule: Windows Hello only",
		"Trust the files? Unlock rule: any 2 of: Touch ID; security key. Cancel": "Trust the files? Unlock rule: any 2 of: Windows Hello; security key. Cancel",
		"Add “Touch ID” to vault prod":                                           "Add “Touch ID” to vault prod",
	} {
		if got := pcReason(in); got != want {
			t.Errorf("%q became %q, not %q", in, got, want)
		}
	}
}
