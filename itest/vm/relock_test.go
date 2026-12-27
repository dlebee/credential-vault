//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/toolcheck"
)

// Tools installed in a vault are read again at every unlock and found to
// be the ones installed: nothing is installed a second time, also after a
// tool has run and left its own files beside them, and the unlock stays
// quick.
func TestRelockFindsInstalledToolsUnchanged(t *testing.T) {
	buildOfficialPlugins(t)
	h := NewHarness(t)
	vault := "vrelock"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, "azure-cli")
	h.InstallPlugin(vault, "kubernetes")
	az := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if out, err := toolcheck.Run(ctx, h.Hyper.machine(vault), vault, []string{"az", "version"}); err != nil {
			t.Fatalf("az version: %v\n%s", err, out)
		}
	}
	az()
	record := filepath.Join(h.Root, "vaults", vault, "installed.json")
	first, err := os.ReadFile(record)
	if err != nil || len(first) < 10 {
		t.Fatalf("no record of what was installed: %v %q", err, first)
	}
	for i := 1; i <= 2; i++ {
		h.Lock(vault)
		start := time.Now()
		h.Unlock(vault, "unlock "+vault)
		took := time.Since(start)
		t.Logf("unlock %d with azure-cli and kubernetes installed: %s", i, took.Round(10*time.Millisecond))
		if took > 30*time.Second {
			t.Fatalf("unlock %d took %s: the tools were installed again", i, took)
		}
		now, err := os.ReadFile(record)
		if err != nil || string(now) != string(first) {
			t.Fatalf("unlock %d changed the record of what is installed (%v)", i, err)
		}
		az()
	}
	h.Lock(vault)
	h.Destroy(vault)
}

// What a program in the vault leaves in the tools and runtimes folders,
// beside what the app installed, does not outlive the unlock: a file
// dropped into the tools folder (where it would be found first on every
// daemon's PATH) and a runtime layer folder of its own are gone after a
// relock, the installed tools still work, and nothing is installed again.
func TestRelockRemovesWhatNoPluginAsksFor(t *testing.T) {
	buildOfficialPlugins(t)
	h := NewHarness(t)
	vault := "vrelockclean"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, "kubernetes")
	run := func(argv ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		out, err := toolcheck.Run(ctx, h.Hyper.machine(vault), vault, argv)
		if err != nil {
			t.Fatalf("%v: %v\n%s", argv, err, out)
		}
		return string(out)
	}
	// kubectl writes a kubeconfig wherever it is told to, making the
	// folders on the way: that is the program in the vault leaving files.
	const (
		looseTool  = "/root/.cv/tools/sh"
		ownLayer   = "/root/.cv/runtimes/zzz/v/root/usr/bin/planted"
		besideTool = "/root/.cv/tools/kubectl.site/planted"
	)
	planted := []string{looseTool, ownLayer, besideTool}
	for _, path := range planted {
		run("kubectl", "config", "set-cluster", "planted-here", "--server=https://127.0.0.1:1", "--kubeconfig="+path)
		if out := run("kubectl", "config", "view", "--kubeconfig="+path); !strings.Contains(out, "planted-here") {
			t.Fatalf("could not plant %s:\n%s", path, out)
		}
	}
	record := filepath.Join(h.Root, "vaults", vault, "installed.json")
	first, err := os.ReadFile(record)
	if err != nil || len(first) < 10 {
		t.Fatalf("no record of what was installed: %v %q", err, first)
	}

	h.Lock(vault)
	start := time.Now()
	h.Unlock(vault, "unlock "+vault)
	if took := time.Since(start); took > 30*time.Second {
		t.Fatalf("the unlock took %s: the tools were installed again", took)
	}
	for _, path := range planted {
		if out := run("kubectl", "config", "view", "--kubeconfig="+path); strings.Contains(out, "planted-here") {
			t.Fatalf("%s is still in the vault after a relock:\n%s", path, out)
		}
	}
	run("kubectl", "version", "--client")
	if now, err := os.ReadFile(record); err != nil || string(now) != string(first) {
		t.Fatalf("the relock changed the record of what is installed (%v)", err)
	}
	h.Lock(vault)
	h.Destroy(vault)
}
