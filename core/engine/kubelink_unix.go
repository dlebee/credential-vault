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
	return err == nil && (dest == k.target || dest == k.old)
}

// otherOwner is the data folder of another copy of the app whose shared
// kubeconfig ~/.kube/config links to, or "". Two copies (an installed one
// and a test one, say) share the person's one file; only one can have it.
func (k kubeHookup) otherOwner() string {
	dest, err := os.Readlink(k.path)
	if err != nil || dest == k.target || dest == k.old {
		return ""
	}
	for _, tail := range []string{filepath.Join("kube-hookup", "config"), filepath.Join("exports", "kubernetes", "kube", "config")} {
		if root, ok := strings.CutSuffix(dest, string(filepath.Separator)+tail); ok && filepath.IsAbs(root) {
			return root
		}
	}
	return ""
}

// linkDest is where ~/.kube/config points.
func (k kubeHookup) linkDest() (string, error) { return os.Readlink(k.path) }

func (k kubeHookup) link() error   { return os.Symlink(k.target, k.path) }
func (k kubeHookup) unlink() error { return os.Remove(k.path) }

// toTarget takes an earlier version's link to the app's file, in one step.
func (k kubeHookup) toTarget() error {
	if dest, err := os.Readlink(k.path); err != nil || dest != k.old {
		return nil
	}
	tmp := k.path + ".cv-tmp"
	_ = os.Remove(tmp)
	if err := os.Symlink(k.target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, k.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// refresh has nothing to do: the link always shows the app's file.
func (k kubeHookup) refresh() error { return nil }
