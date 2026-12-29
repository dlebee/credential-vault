//go:build !windows

package engine

// The mode a file is made with says who can open it.

func copyAccess(_, _ string) error { return nil }

func ownerOnly(string) error { return nil }
