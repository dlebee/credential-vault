//go:build windows

package install

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

var personEnv = envKey{registry.CURRENT_USER, `Environment`}

// SetWrangler sets the variables for the person who runs this, or takes the
// app's out again when token is empty. base is then the address the app had
// set, or "" when the caller does not know it.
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
	if token == "" {
		at, _, err := k.GetStringValue(wranglerBase)
		if err != nil && !errors.Is(err, registry.ErrNotExist) && !errors.Is(err, registry.ErrUnexpectedType) {
			return fmt.Errorf("your environment variables: %w", err)
		}
		drop := wranglerDrop(at, now, base)
		if len(drop) == 0 {
			return nil // nothing of ours is there
		}
		for _, name := range drop {
			if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
				return fmt.Errorf("your environment variables: %w", err)
			}
		}
		announce()
		return nil
	}
	if now != "" && !strings.HasPrefix(now, wranglerOurs) {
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
