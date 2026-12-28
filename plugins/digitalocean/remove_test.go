//go:build fakes

package digitalocean_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// Removing the plugin takes the API token off the vault's disk: at once
// from an open vault, also when the daemon does not answer, and at the next
// unlock when the vault was locked.
func TestRemoveDeletesTheToken(t *testing.T) {
	for _, how := range []string{"open", "daemon does not start", "locked"} {
		t.Run(how, func(t *testing.T) {
			requireWasip1(t)
			h := newEngineHarness(t)
			disk, err := os.MkdirTemp("/tmp", "cvdisk")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(disk) })
			h.disk = disk
			ctx := context.Background()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			unlock := func() {
				t.Helper()
				h.approve(1)
				must(h.eng.Unlock(ctx, "prod", "unlock prod", 0))
			}
			h.approve(1)
			must(h.eng.Setup(ctx))
			h.approve(1)
			_, err = h.eng.CreateVault(ctx, "prod", vaults.Options{UnlockFor: 15 * time.Minute})
			must(err)
			unlock()
			plan, err := h.eng.Plan(ctx, installer.Source{
				Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/digitalocean"},
				Folder: &releases.LocalFolder{Dir: h.dist},
			}, "prod", nil)
			must(err)
			h.approve(1)
			must(h.eng.Install(ctx, plan, installer.Choices{}, ""))
			must(h.prompt.Script(promptfake.Answer{Value: []byte(engineToken)}))
			_, err = h.eng.PluginEvent(ctx, "prod", "digitalocean", protocol.UIParams{Kind: protocol.UIClick, ID: "do-sign-in"})
			must(err)
			waitUntil(t, func() bool {
				v, err := h.eng.PluginView(ctx, "prod", "digitalocean")
				return err == nil && strings.Contains(string(v), "lab@example.com")
			})
			hasToken := func() bool {
				raw, _ := os.ReadFile(filepath.Join(disk, "home", ".config", "doctl", "config.yaml"))
				return strings.Contains(string(raw), engineToken)
			}
			if !hasToken() {
				t.Fatal("no token on the vault's disk after the sign-in")
			}
			if how != "open" {
				must(h.eng.Lock("prod"))
			}
			if how == "daemon does not start" {
				must(os.WriteFile(h.daemon, []byte("#!/bin/sh\nexit 1\n"), 0o755))
				unlock()
			}
			h.approve(1)
			must(h.eng.Remove(ctx, "prod", "digitalocean", ""))
			if how == "locked" {
				unlock()
			}
			if hasToken() {
				t.Fatal("the removed plugin's API token is still on the vault's disk")
			}
		})
	}
}
