//go:build fakes

package linode_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// Removing the plugin takes the API token off the vault's disk: at once
// from an open vault, at the next unlock when the vault was locked.
func TestRemoveDeletesTheToken(t *testing.T) {
	for _, how := range []string{"open", "locked"} {
		t.Run(how, func(t *testing.T) {
			h := newHarness(t)
			disk, err := os.MkdirTemp("/tmp", "cvdisk")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(disk) })
			h.disk = disk
			h.createAndUnlock()
			if err := h.installLinode(h.dist); err != nil {
				t.Fatal(err)
			}
			if err := h.prompt.Script(promptfake.Answer{Value: []byte(inetfake.DefaultLinodeToken)}); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if _, err := h.eng.PluginEvent(ctx, "prod", "linode", protocol.UIParams{Kind: protocol.UIClick, ID: "linode-signin"}); err != nil {
				t.Fatal(err)
			}
			hasToken := func() bool {
				raw, _ := os.ReadFile(filepath.Join(disk, "home", ".config", "linode-cli"))
				return strings.Contains(string(raw), inetfake.DefaultLinodeToken)
			}
			if !hasToken() {
				t.Fatal("no token on the vault's disk after the sign-in")
			}
			if how == "locked" {
				if err := h.eng.Lock("prod"); err != nil {
					t.Fatal(err)
				}
			}
			h.approve(1)
			if err := h.eng.Remove(ctx, "prod", "linode", ""); err != nil {
				t.Fatal(err)
			}
			if how == "locked" {
				h.approve(1)
				if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
					t.Fatal(err)
				}
			}
			if hasToken() {
				t.Fatal("the removed plugin's API token is still on the vault's disk")
			}
		})
	}
}
