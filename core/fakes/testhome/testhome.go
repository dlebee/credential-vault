//go:build fakes

// Package testhome gives a test program a home folder of its own. The
// engine edits files in the home folder for the "Use on this Mac" switches
// (~/.zshrc, ~/.gitconfig, ~/.kube/config), and also puts them back when a
// plugin leaves its last vault, so a test must never run with the real one.
package testhome

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Use makes a new home folder and points HOME (on Windows, USERPROFILE too) at it. Go keeps its toolchain
// and caches, so tests started by go test can still build. Call remove when the program ends.
func Use() (remove func(), err error) {
	names := []string{"GOROOT", "GOPATH", "GOMODCACHE", "GOCACHE"}
	if out, err := exec.Command("go", append([]string{"env"}, names...)...).Output(); err == nil {
		vals := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
		for i, v := range vals {
			if i > 0 && i < len(names) && v != "" {
				_ = os.Setenv(names[i], v)
			}
		}
		// A version manager's go finds its versions through HOME.
		_ = os.Setenv("PATH", filepath.Join(vals[0], "bin")+string(filepath.ListSeparator)+os.Getenv("PATH"))
	}
	dir, err := os.MkdirTemp("", "cvhome")
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"HOME", "USERPROFILE"} { // Windows asks for the second
		if err := os.Setenv(name, dir); err != nil {
			return nil, err
		}
	}
	if runtime.GOOS == "windows" {
		// The fake VM starts the plugins' daemons here, under the names they
		// have in the guest, without .exe: "." lets a name be the whole name.
		if err := os.Setenv("PATHEXT", ".COM;.EXE;.BAT;.CMD;."); err != nil {
			return nil, err
		}
	}
	return func() { _ = os.RemoveAll(dir) }, nil
}

// TempRoot is where tests make a folder that sockets go in: a socket's path
// must be short, and macOS' own temporary folder is long. Windows has no
// /tmp; there it is the usual temporary folder.
func TempRoot() string {
	if runtime.GOOS == "windows" {
		return os.TempDir()
	}
	return "/tmp"
}
