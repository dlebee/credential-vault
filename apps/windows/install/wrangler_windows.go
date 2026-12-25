//go:build windows

package install

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// The Cloudflare tab's "Use this sign-in for wrangler" sets two environment
// variables of the person's own. The token is a placeholder.

const (
	wranglerBase  = "CLOUDFLARE_API_BASE_URL"
	wranglerToken = "CLOUDFLARE_API_TOKEN"
	// wranglerOurs is how every placeholder starts.
	wranglerOurs = "cv-vault-"
)

var personEnv = envKey{registry.CURRENT_USER, `Environment`}

// SetWrangler sets the variables for the person who runs this, or takes the
// app's out again when token is empty.
func SetWrangler(base, token string) error { return setWrangler(personEnv, base, token) }

func setWrangler(env envKey, base, token string) error {
	k, err := registry.OpenKey(env.root, env.path, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("your environment variables: %w", err)
	}
	defer k.Close()
	now, _, err := k.GetStringValue(wranglerToken)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("your environment variables: %w", err)
	}
	ours := strings.HasPrefix(now, wranglerOurs)
	if token == "" {
		if !ours {
			return nil // nothing of ours is there
		}
		for _, name := range []string{wranglerToken, wranglerBase} {
			if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
				return fmt.Errorf("your environment variables: %w", err)
			}
		}
		announce()
		return nil
	}
	if now != "" && !ours {
		return errors.New("you have a " + wranglerToken + " environment variable of your own. Remove it first")
	}
	if err := errors.Join(k.SetStringValue(wranglerBase, base), k.SetStringValue(wranglerToken, token)); err != nil {
		return fmt.Errorf("your environment variables: %w", err)
	}
	announce()
	return nil
}

// dropWrangler takes the variables away from everybody who is signed in to
// the PC, when the app is removed.
func dropWrangler() {
	people, err := registry.USERS.ReadSubKeyNames(-1)
	if err != nil {
		return
	}
	for _, sid := range people {
		_ = setWrangler(envKey{registry.USERS, sid + `\Environment`}, "", "")
	}
}
