package install

import (
	"slices"
	"testing"
)

// Switching off decides for each variable by itself: the app's address goes
// whatever the token is, and what the person set stays.
func TestWranglerDrop(t *testing.T) {
	const ours = "http://127.0.0.1:49152/client/v4"
	for _, tc := range []struct {
		name, base, token string
		want              []string
	}{
		{"both ours", ours, "cv-vault-one", []string{wranglerBase, wranglerToken}},
		{"the person's token beside our address", ours, "mine", []string{wranglerBase}},
		{"the token was removed", ours, "", []string{wranglerBase}},
		{"the person's address beside our token", "https://api.example.com/client/v4", "cv-vault-one", []string{wranglerToken}},
		{"nothing of ours", "https://api.cloudflare.com/client/v4", "mine", nil},
		{"another local address", "http://127.0.0.1:8080/other", "mine", nil},
		{"a longer address", ours + "/x", "mine", nil},
		{"another host", "http://127.0.0.1:1@example.com/client/v4", "mine", nil},
		{"nothing set", "", "", nil},
	} {
		if got := wranglerDrop(tc.base, tc.token); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
