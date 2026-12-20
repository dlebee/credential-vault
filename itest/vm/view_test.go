//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The plugin's own view must see its tools: this is what the app shows.
// A tool that passes its check through the agent but that the plugin's
// daemon cannot run shows as "missing" in the app.
func TestPluginViewSeesTools(t *testing.T) {
	buildOfficialPlugins(t)
	cases := []struct{ id, vault, missing string }{
		{"azure-cli", "vazview", `"missing"`},
		{"kubernetes", "vkview", `"missing"`},
		{"github-cli", "vghview", `"missing"`},
		{"git", "vgitview", `"missing"`},
		{"digitalocean", "vdoview", `"missing"`},
		{"linode", "vlinview", `"missing"`},
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			h := NewHarness(t)
			h.CreateVault(c.vault)
			h.Unlock(c.vault, "unlock "+c.vault)
			h.InstallPlugin(c.vault, c.id)
			var view string
			deadline := time.Now().Add(90 * time.Second)
			for {
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				raw, err := h.Engine.PluginView(ctx, c.vault, c.id)
				cancel()
				view = string(raw)
				if err == nil && !strings.Contains(view, c.missing) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("view still reports a missing tool (err %v):\n%s", err, view)
				}
				time.Sleep(3 * time.Second)
			}
			t.Logf("view: %s", view)
			for _, bad := range []string{"not found", "no such file", "exec format", "cannot run", "not installed"} {
				if strings.Contains(strings.ToLower(view), bad) {
					t.Errorf("view mentions %q", bad)
				}
			}
			h.Lock(c.vault)
			h.Destroy(c.vault)
		})
	}
}
