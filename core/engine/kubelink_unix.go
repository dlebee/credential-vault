//go:build !windows

package engine

import (
	"os"
	"path/filepath"
	"strings"
)

// linked reports whether ~/.kube/config is the app's own.
func (k kubeHookup) linked() bool {
	dest, err := os.Readlink(k.path)
	return err == nil && dest == k.target
}

// otherOwner is the data folder of another copy of the app whose shared
// kubeconfig ~/.kube/config links to, or "". Two copies (an installed one
// and a test one, say) share the person's one file; only one can have it.
func (k kubeHookup) otherOwner() string {
	dest, err := os.Readlink(k.path)
	if err != nil || dest == k.target {
		return ""
	}
	tail := filepath.Join("exports", "kubernetes", "kube", "config")
	root, ok := strings.CutSuffix(dest, string(filepath.Separator)+tail)
	if !ok || !filepath.IsAbs(root) {
		return ""
	}
	return root
}

// linkDest is where ~/.kube/config points.
func (k kubeHookup) linkDest() (string, error) { return os.Readlink(k.path) }

func (k kubeHookup) link() error   { return os.Symlink(k.target, k.path) }
func (k kubeHookup) unlink() error { return os.Remove(k.path) }

// refresh has nothing to do: the link always shows the shared export.
func (k kubeHookup) refresh() error { return nil }
