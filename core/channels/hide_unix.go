//go:build !windows

package channels

func hide(string) error { return nil } // mode 0600 says it
