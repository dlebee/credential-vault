//go:build windows

package channels

import "github.com/dlebee/credential-vault/core/winsec"

// hide keeps the app's own keys from the person's programs, which read their
// certificates in the same folder when the app runs as a service.
func hide(path string) error { return winsec.Hide(path) }
