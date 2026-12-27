//go:build fakes

package engine_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/releases"
)

// withMinApp copies the hello release with minApp set in its manifest.
func withMinApp(t *testing.T, dist, minApp string) string {
	t.Helper()
	return rewriteManifest(t, dist, func(text string) string {
		return strings.Replace(text, "protocol:", fmt.Sprintf("minApp: %q\nprotocol:", minApp), 1)
	})
}

func TestPlanRefusesNewerMinApp(t *testing.T) {
	h := newHarness(t, func(c *engine.Config) { c.AppVersion = "0.8.0" })
	// A released app installs from a folder only with its switch on.
	h.eng.SetFolderCheck(func(context.Context) error { return nil })
	h.createAndUnlock()
	dir := withMinApp(t, h.dist, "0.9.0")
	err := h.installHello(dir)
	if !errors.Is(err, installer.ErrAppTooOld) {
		t.Fatalf("install = %v, want ErrAppTooOld", err)
	}
	want := "needs Credential Vault 0.9.0 or newer; this is 0.8.0. Update Credential Vault first."
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not contain %q", err.Error(), want)
	}
	recs, err := h.eng.Installed("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 0 {
		t.Fatalf("installed = %+v", recs)
	}

	// The same release installs on an app that is new enough.
	ok := newHarness(t, func(c *engine.Config) { c.AppVersion = "0.9.0" })
	ok.eng.SetFolderCheck(func(context.Context) error { return nil })
	ok.createAndUnlock()
	if err := ok.installHello(withMinApp(t, ok.dist, "0.9.0")); err != nil {
		t.Fatal(err)
	}
}

func TestDevBuildSkipsMinApp(t *testing.T) {
	h := newHarness(t, func(c *engine.Config) { c.AppVersion = "dev" })
	h.createAndUnlock()
	if err := h.installHello(withMinApp(t, h.dist, "99.0.0")); err != nil {
		t.Fatal(err)
	}
}

var gitUpdateText = "Update Git: this version of Credential Vault needs Git 0.2.0 or newer to set up git on " + device.This + "."

// installRawGit installs an official-looking Git whose plugin.wasm writes
// git config text at start, as Git 0.1.0 did, at the given version.
func installRawGit(t *testing.T, h *harness, version string) {
	t.Helper()
	dist := buildExportPlugin(t, "git", "plugins/git", []string{"config", "{{vault}}.gitconfig"}, "prod.gitconfig", "[user]\n\tname = x\n")
	if version != "0.1.0" {
		dist = rewriteManifest(t, dist, func(text string) string {
			return strings.Replace(text, `version: "0.1.0"`, fmt.Sprintf("version: %q", version), 1)
		})
	}
	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/git"},
		Folder: &releases.LocalFolder{Dir: dist},
	}
	plan, err := h.eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Install(context.Background(), plan, installer.Choices{}, "Add Git to vault prod."); err != nil {
		t.Fatal(err)
	}
}

func gitNotice(t *testing.T, h *harness) string {
	t.Helper()
	recs, err := h.eng.Installed("prod")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.ID == "git" {
			return r.Notice
		}
	}
	t.Fatal("git is not installed")
	return ""
}

// An old Git on this app is never silent: its refused export is audited
// with the update message, its own tab status shows it, and the installed
// record carries it for the app's banner.
func TestOldGitAsksForUpdate(t *testing.T) {
	for _, version := range []string{"0.1.0", "0.2.0"} {
		t.Run(version, func(t *testing.T) {
			h := newHarness(t)
			h.createAndUnlock()
			installRawGit(t, h, version)
			if got := gitNotice(t, h); got != gitUpdateText {
				t.Fatalf("notice = %q", got)
			}
			rows, err := h.eng.Audit("prod", audit.Filter{Kind: "export.refuse"})
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) == 0 || !strings.Contains(rows[len(rows)-1].Fields["reason"], gitUpdateText) {
				t.Fatalf("export.refuse = %+v", rows)
			}
			view, err := h.eng.PluginView(context.Background(), "prod", "git")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(view), gitUpdateText) {
				t.Fatalf("view = %s", view)
			}
		})
	}
}

// A Git that sends gitConfig data, and any other plugin, carries no notice.
func TestCurrentGitNoNotice(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	dist := buildExportPlugin(t, "git", "plugins/git", []string{"config", "{{vault}}.gitconfig"}, "", "")
	dist = rewriteManifest(t, dist, func(text string) string {
		return strings.Replace(text, `version: "0.1.0"`, `version: "0.2.0"`, 1)
	})
	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/git"},
		Folder: &releases.LocalFolder{Dir: dist},
	}
	plan, err := h.eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Install(context.Background(), plan, installer.Choices{}, "Add Git to vault prod."); err != nil {
		t.Fatal(err)
	}
	if got := gitNotice(t, h); got != "" {
		t.Fatalf("notice = %q", got)
	}
}
