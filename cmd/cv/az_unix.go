//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	azInstall  = "brew install azure-cli"
	azHomeEnv  = "HOME"
	azCoreMore = "" // more settings of [core]
)

func isAZ(argv0 string) bool { return filepath.Base(argv0) == "az" }

func azNaming(vault string) string { return azVaultEnv + "=" + vault + " az …" }

func sameEnv(a, b string) bool { return a == b }

// azFolder is the folder az gets for vault.
func azFolder(root, _, vault string) string { return filepath.Join(root, "az-mac", vault) }

func azReplace(from, to string) error { return os.Rename(from, to) }

func execAZ(run azRun, args []string) (int, error) {
	return 0, syscall.Exec(run.path, append([]string{run.path}, args...), run.env)
}

// azPlace finds the link this process was started through: the app's data
// folder is the one that holds it.
func azPlace(argv0, path string) (self, root string, err error) {
	exe, err := os.Executable()
	if err != nil {
		return "", "", err
	}
	if self, err = filepath.EvalSymlinks(exe); err != nil {
		return "", "", err
	}
	links := []string{argv0}
	if !strings.Contains(argv0, "/") {
		links = nil
		for _, dir := range filepath.SplitList(path) {
			links = append(links, filepath.Join(dir, "az"))
		}
	}
	for _, l := range links {
		if real, err := filepath.EvalSymlinks(l); err != nil || real != self || filepath.Base(filepath.Dir(l)) != "bin" {
			continue
		}
		if abs, err := filepath.Abs(l); err == nil {
			return self, filepath.Dir(filepath.Dir(abs)), nil
		}
	}
	root, err = rootDir()
	return self, root, err
}

// azIn returns the az in dir, or "" when it has none that can run. back says
// it leads to this helper, whose real path is self.
func azIn(dir, self string) (file string, back bool) {
	file = filepath.Join(dir, "az")
	real, err := filepath.EvalSymlinks(file)
	if err != nil {
		return "", false
	}
	if real == self {
		return "", true
	}
	fi, err := os.Stat(real)
	if err != nil || !filepath.IsAbs(file) || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
		return "", false
	}
	return file, false
}
