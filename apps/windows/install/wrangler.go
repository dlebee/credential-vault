package install

import (
	"regexp"
	"strings"
)

// The Wrangler tab's "Use this sign-in for wrangler" sets two environment
// variables of the person's own. The token is a placeholder.

const (
	wranglerBase  = "CLOUDFLARE_API_BASE_URL"
	wranglerToken = "CLOUDFLARE_API_TOKEN"
	// wranglerOurs is how every placeholder starts.
	wranglerOurs = "cv-vault-"
)

// wranglerOurBase is the only form of address the app sets.
var wranglerOurBase = regexp.MustCompile(`^http://127\.0\.0\.1:[0-9]{1,5}/client/v4$`)

// wranglerDrop names the variables to delete when the switch goes off, given
// what they hold now. Each is looked at by itself: the app's address goes
// also when the token beside it is the person's own, or wrangler would send
// that token to a port the app no longer answers on. The person's own token,
// and an address of their own, stay.
//
// own is the address the app set, when the caller knows it: only that one is
// the app's then, and another address on this computer (a stand-in for
// Cloudflare's API that the person runs) stays. Without it every address of
// the app's form counts as the app's.
func wranglerDrop(base, token, own string) []string {
	var drop []string
	if ours := wranglerOurBase.MatchString(base); ours && (own == "" || base == own) {
		drop = append(drop, wranglerBase)
	}
	if strings.HasPrefix(token, wranglerOurs) {
		drop = append(drop, wranglerToken)
	}
	return drop
}
