//go:build !windows

package engine

import "os"

// linked reports whether ~/.kube/config is the app's own.
func (k kubeHookup) linked() bool {
	dest, err := os.Readlink(k.path)
	return err == nil && dest == k.target
}

func (k kubeHookup) link() error   { return os.Symlink(k.target, k.path) }
func (k kubeHookup) unlink() error { return os.Remove(k.path) }

// refresh has nothing to do: the link always shows the shared export.
func (k kubeHookup) refresh() error { return nil }
