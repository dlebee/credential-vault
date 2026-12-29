//go:build fakes

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
)

// pluginIDs are the shipped plugins, in catalog order.
var pluginIDs = []string{"kubernetes", "azure-cli", "github-cli", "git", "digitalocean", "linode", "wrangler", "ssh", "kevaso", "kevaso-admin"}

// pluginBuild is the host-side output of one plugin: a release folder and
// the darwin daemons the fake VM runs in-process.
type pluginBuild struct {
	ID      string
	Dist    string
	Daemons map[string]string
}

type pluginSet struct {
	Root     string
	Cache    string
	Plugins  map[string]pluginBuild
	BinDir   string
	Standins standins
}

type standins struct {
	K8s     string
	Cluster string
	Azure   string
	GitHub  string
	DO      string
	Linode  string
	Git     string
	Kubectl string
}

var (
	pluginOnce sync.Once
	pluginGot  *pluginSet
	pluginErr  error
)

func repoRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dir := wd
	for {
		b, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil && strings.Contains(string(b), "module github.com/dlebee/credential-vault") {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("cv-uitest: go.mod not found above %s", wd)
		}
		dir = parent
	}
}

func ensurePlugins(pluginsFlag string) (*pluginSet, error) {
	pluginOnce.Do(func() {
		pluginGot, pluginErr = buildPlugins(pluginsFlag)
	})
	if pluginErr != nil {
		// Allow a later call to retry after a failed first build.
		pluginOnce = sync.Once{}
	}
	return pluginGot, pluginErr
}

func buildPlugins(pluginsFlag string) (*pluginSet, error) {
	root, err := repoRoot()
	if err != nil {
		return nil, err
	}
	src := pluginsFlag
	if src == "" {
		src = filepath.Join(root, "plugins")
	}
	if !filepath.IsAbs(src) {
		abs, err := filepath.Abs(src)
		if err != nil {
			return nil, err
		}
		src = abs
	}
	// Keep the cache off TMPDIR. Playwright gives each server its own
	// TMPDIR so tool fetches do not collide; a private plugin cache would
	// rebuild every plugin on every test.
	cache := filepath.Join("/tmp", "cv-uitest-plugin-cache")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		return nil, fmt.Errorf("cv-uitest: plugin cache: %w", err)
	}
	var out *pluginSet
	if err := withCacheLock(cache, func() error {
		built, err := buildPluginsLocked(root, src, cache)
		if err != nil {
			return err
		}
		out = built
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

func buildPluginsLocked(root, src, cache string) (*pluginSet, error) {
	out := &pluginSet{
		Root:    root,
		Cache:   cache,
		Plugins: map[string]pluginBuild{},
		BinDir:  filepath.Join(cache, "bin"),
	}
	if err := os.MkdirAll(out.BinDir, 0o700); err != nil {
		return nil, err
	}
	for _, id := range pluginIDs {
		b, err := buildOnePlugin(root, src, cache, id)
		if err != nil {
			return nil, err
		}
		out.Plugins[id] = b
	}
	st, err := buildStandins(root, src, out.BinDir)
	if err != nil {
		return nil, err
	}
	out.Standins = st
	if err := writeDispatchers(out); err != nil {
		return nil, err
	}
	return out, nil
}

func withCacheLock(cache string, fn func() error) error {
	f, err := os.OpenFile(filepath.Join(cache, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("cv-uitest: plugin cache lock: %w", err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("cv-uitest: plugin cache lock: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

func buildOnePlugin(repo, srcRoot, cache, id string) (pluginBuild, error) {
	dir := filepath.Join(srcRoot, id)
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return pluginBuild{}, fmt.Errorf("cv-uitest: plugin %s: %v", id, err)
	}
	// The cache is shared by every checkout on this Mac, so the release
	// folder and the host builds are keyed by their sources: a changed
	// manifest, wasm or daemon is never served stale. plugins/<id>/dist is
	// not used: it may be from an older checkout state.
	key, err := sourceKey(dir, repo)
	if err != nil {
		return pluginBuild{}, err
	}
	dist := filepath.Join(cache, id, "dist-"+key)
	if _, err := os.Stat(filepath.Join(dist, "SHA256SUMS")); err != nil {
		tmp := dist + ".tmp"
		_ = os.RemoveAll(tmp)
		if err := os.MkdirAll(tmp, 0o700); err != nil {
			return pluginBuild{}, err
		}
		cmd := exec.Command("make", "dist", "DIST="+tmp)
		cmd.Dir = dir
		if b, err := cmd.CombinedOutput(); err != nil {
			_ = os.RemoveAll(tmp)
			return pluginBuild{}, fmt.Errorf("cv-uitest: make dist %s: %v\n%s", id, err, b)
		}
		if err := os.Rename(tmp, dist); err != nil {
			return pluginBuild{}, err
		}
	}
	hostDir := filepath.Join(cache, id, "host-"+key)
	if err := os.MkdirAll(hostDir, 0o700); err != nil {
		return pluginBuild{}, err
	}
	daemons := map[string]string{}
	switch id {
	case "kubernetes":
		p, err := goBuild(dir, hostDir, "kubed", "./kubed", false)
		if err != nil {
			return pluginBuild{}, err
		}
		daemons["kubed"] = p
	case "git":
		p, err := goBuild(dir, hostDir, "proxy", "./proxy", true)
		if err != nil {
			return pluginBuild{}, err
		}
		daemons["proxy"] = p
		a, err := goBuild(dir, hostDir, "agent", "./agent", true)
		if err != nil {
			return pluginBuild{}, err
		}
		daemons["agent"] = a
	case "ssh":
		a, err := goBuild(dir, hostDir, "agent", "./agent", false)
		if err != nil {
			return pluginBuild{}, err
		}
		daemons["agent"] = a
	case "kevaso", "kevaso-admin":
		p, err := goBuild(dir, hostDir, "kvod", "./kvod", false)
		if err != nil {
			return pluginBuild{}, err
		}
		daemons["kvod"] = p
	default:
		p, err := goBuild(dir, hostDir, "cli", "./cli", id == "digitalocean" || id == "linode")
		if err != nil {
			return pluginBuild{}, err
		}
		daemons["cli"] = p
	}
	return pluginBuild{ID: id, Dist: dist, Daemons: daemons}, nil
}

// goBuild always builds: a stand-in kept from an earlier run would test
// old code. Go's own build cache makes an unchanged rebuild quick. It
// writes to a temporary name and renames, so a running harness never sees
// half a binary (callers hold the cache lock).
// No VCS stamp: the harness puts a stand-in git first on PATH.
func goBuild(modDir, outDir, name, pkg string, fakes bool) (string, error) {
	dst := filepath.Join(outDir, name)
	tmp := dst + ".new"
	args := []string{"build", "-buildvcs=false", "-trimpath", "-o", tmp}
	if fakes {
		args = append(args, "-tags", "fakes")
	}
	args = append(args, pkg)
	cmd := exec.Command("go", args...)
	cmd.Dir = modDir
	if b, err := cmd.CombinedOutput(); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("cv-uitest: go build %s %s: %v\n%s", filepath.Base(modDir), pkg, err, b)
	}
	if err := os.Rename(tmp, dst); err != nil {
		return "", err
	}
	return dst, nil
}

func buildStandins(repo, srcRoot, binDir string) (standins, error) {
	var st standins
	var err error
	st.K8s, err = goBuild(filepath.Join(srcRoot, "kubernetes", "testdata", "standin"), binDir, "k8s-standin", ".", false)
	if err != nil {
		return st, err
	}
	st.Cluster, err = goBuild(filepath.Join(repo, "cmd", "cv-uitest"), binDir, "cluster-standin", "./testdata/clusterstandin", false)
	if err != nil {
		return st, err
	}
	st.Azure, err = goBuild(filepath.Join(srcRoot, "azure-cli"), binDir, "azstandin", "./azstandin", false)
	if err != nil {
		return st, err
	}
	st.GitHub, err = goBuild(filepath.Join(srcRoot, "github-cli"), binDir, "gh", "./standin", false)
	if err != nil {
		return st, err
	}
	st.DO, err = goBuild(filepath.Join(srcRoot, "digitalocean", "doctlstandin"), binDir, "doctlstandin", ".", false)
	if err != nil {
		return st, err
	}
	st.Linode, err = goBuild(filepath.Join(srcRoot, "linode", "testdata", "standin"), binDir, "linode-standin", ".", false)
	if err != nil {
		return st, err
	}
	gitPath := filepath.Join(binDir, "git")
	if err := os.WriteFile(gitPath, []byte("#!/bin/sh\necho git version 2.47.1\n"), 0o755); err != nil {
		return st, err
	}
	st.Git = gitPath
	return st, nil
}

func writeDispatchers(set *pluginSet) error {
	// The cluster stand-in keys off argv[0], so each tool is a copy named
	// az, doctl, or linode-cli.
	k8sDir := filepath.Join(set.BinDir, "k8s")
	if err := os.MkdirAll(k8sDir, 0o700); err != nil {
		return err
	}
	k8sAz := filepath.Join(k8sDir, "az")
	k8sDo := filepath.Join(k8sDir, "doctl")
	k8sLi := filepath.Join(k8sDir, "linode-cli")
	if err := copyExec(filepath.Join(set.BinDir, "kubectl"), set.Standins.K8s); err != nil {
		return err
	}
	if err := copyAs(k8sAz, set.Standins.Cluster); err != nil {
		return err
	}
	if err := copyAs(k8sDo, set.Standins.Cluster); err != nil {
		return err
	}
	if err := copyAs(k8sLi, set.Standins.Cluster); err != nil {
		return err
	}
	if err := copyExec(filepath.Join(set.BinDir, "kubelogin"), set.Standins.Azure); err != nil {
		return err
	}
	az := fmt.Sprintf(`#!/bin/sh
joined="$*"
case "$joined" in
  *"aks "*|*"get-credentials"*|*"account list"*) exec %q "$@" ;;
  *) exec %q "$@" ;;
esac
`, k8sAz, set.Standins.Azure)
	if err := os.WriteFile(filepath.Join(set.BinDir, "az"), []byte(az), 0o755); err != nil {
		return err
	}
	doctl := fmt.Sprintf(`#!/bin/sh
joined="$*"
case "$joined" in
  *"kubeconfig"*|*"cluster list"*) exec %q "$@" ;;
  *) exec %q "$@" ;;
esac
`, k8sDo, set.Standins.DO)
	if err := os.WriteFile(filepath.Join(set.BinDir, "doctl"), []byte(doctl), 0o755); err != nil {
		return err
	}
	linode := fmt.Sprintf(`#!/bin/sh
joined="$*"
case "$joined" in
  *"kubeconfig-view"*|*"clusters-list"*) exec %q "$@" ;;
  *) exec %q "$@" ;;
esac
`, k8sLi, set.Standins.Linode)
	if err := os.WriteFile(filepath.Join(set.BinDir, "linode-cli"), []byte(linode), 0o755); err != nil {
		return err
	}
	_ = runtime.GOARCH
	return nil
}

func copyAs(dst, src string) error {
	return copyExec(dst, src)
}

func copyExec(dst, src string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o755)
}

func (s *pluginSet) daemonFile(plugin, daemon, installed string) (string, error) {
	p, ok := s.Plugins[plugin]
	if !ok {
		return installed, nil
	}
	path, ok := p.Daemons[daemon]
	if !ok {
		return "", fmt.Errorf("cv-uitest: no host daemon for %s/%s", plugin, daemon)
	}
	return path, nil
}

// sourceKey hashes the Go sources a plugin's daemons build from: the
// plugin module and the shared spec, guest and core packages it replaces
// in from the repository root.
func sourceKey(pluginDir, repo string) (string, error) {
	h := sha256.New()
	roots := []string{pluginDir}
	for _, d := range []string{"spec", "guest", "core"} {
		roots = append(roots, filepath.Join(repo, d))
	}
	roots = append(roots, filepath.Join(repo, "go.mod"), filepath.Join(repo, "go.sum"))
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case "dist", "node_modules", "testdata", ".git":
					if path != root {
						return filepath.SkipDir
					}
				}
				return nil
			}
			name := d.Name()
			// Everything in the plugin (manifest, wasm, assets); only Go
			// sources from the shared packages.
			if root != pluginDir && !strings.HasSuffix(name, ".go") && name != "go.mod" && name != "go.sum" {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(repo, path)
			fmt.Fprintf(h, "%s\x00%d\x00", rel, len(b))
			h.Write(b)
			return nil
		})
		if err != nil {
			return "", fmt.Errorf("cv-uitest: hash %s: %w", root, err)
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:16], nil
}
