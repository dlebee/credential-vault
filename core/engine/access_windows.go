//go:build windows

package engine

import "github.com/dlebee/credential-vault/core/winsec"

// A new file on Windows takes the rights of its folder, whatever its mode.

func copyAccess(from, to string) error { return winsec.CopyAccess(from, to) }

func ownerOnly(path string) error { return winsec.OwnerOnly(path) }
