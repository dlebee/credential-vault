package main

import (
	"strings"
	"testing"
)

// The data disk is mounted on /root: no folder there is on init's PATH,
// and init's helpers are named by full path in the initramfs.
func TestInitPathIsSystemOnly(t *testing.T) {
	for _, dir := range strings.Split(initPath, ":") {
		if dir == "" || dir == "." || !strings.HasPrefix(dir, "/") || strings.HasPrefix(dir, "/root") || strings.HasPrefix(dir, "/tmp") || strings.HasPrefix(dir, "/run") {
			t.Fatalf("init would look for programs in %q", dir)
		}
	}
	if !strings.HasPrefix(daemonPath, "/root/.cv/tools:") {
		t.Fatalf("daemons no longer find the vault's tools first: %q", daemonPath)
	}
}
