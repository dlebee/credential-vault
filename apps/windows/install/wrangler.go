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
func wranglerDrop(base, token string) []string {
	var drop []string
	if wranglerOurBase.MatchString(base) {
		drop = append(drop, wranglerBase)
	}
	if strings.HasPrefix(token, wranglerOurs) {
		drop = append(drop, wranglerToken)
	}
	return drop
}
