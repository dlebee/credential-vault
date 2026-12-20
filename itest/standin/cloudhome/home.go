//go:build fakes

// Package cloudhome finds DigitalOcean and Linode CLI config files in the
// in-process guest. kubed runs those CLIs with the daemon environment, which
// has no HOME, so the stand-ins look through the guest directory.
package cloudhome

import (
	"os"
	"path/filepath"
	"strings"
)

// GuestRoot is the in-process guest directory that holds data/ and run/.
func GuestRoot() string {
	data := strings.TrimSpace(os.Getenv("CV_DATA_DIR"))
	if data != "" {
		// Supervisor sets CV_DATA_DIR to <guest>/data/<plugin>/<daemon>.
		return filepath.Dir(filepath.Dir(filepath.Dir(data)))
	}
	if sock := strings.TrimSpace(os.Getenv("CV_CONTROL_SOCKET")); sock != "" {
		if i := strings.LastIndex(sock, string(filepath.Separator)+"run"+string(filepath.Separator)); i >= 0 {
			return sock[:i]
		}
	}
	return ""
}

// Home is the vault's one home, HOME, where each CLI keeps its login in
// its usual folder (~/.azure, ~/.config/doctl, ~/.config/linode-cli). The
// supervisor gives every daemon the same HOME, so kubed sees the logins
// the cloud plugins made. Stand-ins look only there.
func Home() string {
	return strings.TrimSpace(os.Getenv("HOME"))
}
