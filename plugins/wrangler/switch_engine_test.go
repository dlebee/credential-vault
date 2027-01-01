//go:build fakes

package wrangler_test

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// A terminal's settings go on working for as long as a vault's switch stays
// on: over locks, over the app starting again, and from one vault to the next.
// Once no switch is on they are worth nothing, also after one is on again.
func TestEngineSwitch(t *testing.T) {
	requireWasip1(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	h := newEngineHarness(t)
	ctx := context.Background()

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	unlock := func(vault string) {
		t.Helper()
		h.approve(1)
		must(h.eng.Unlock(ctx, vault, "unlock "+vault, 0))
	}
	event := func(vault string, ev protocol.UIParams) string {
		t.Helper()
		v, err := h.eng.PluginEvent(ctx, vault, "wrangler", ev)
		must(err)
		return string(v)
	}
	// One terminal: the settings it was opened with.
	type terminal struct{ base, token string }
	settings := regexp.MustCompile(`(?s)BASE_URL='(http://127[^']+)'.*TOKEN='(cv-vault-[0-9a-f]{64})'`)
	open := func() terminal {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(h.root, "wrangler", "env.sh"))
		must(err)
		found := settings.FindStringSubmatch(string(raw))
		if found == nil {
			t.Fatalf("env.sh:\n%s", raw)
		}
		return terminal{found[1], found[2]}
	}
	toggle := func(vault string, on bool) {
		t.Helper()
		if on {
			h.approve(1)
		}
		if v := event(vault, protocol.UIParams{Kind: protocol.UIToggle, ID: "wrangler-terminal", On: &on}); strings.Contains(v, `"level":"error"`) {
			t.Fatalf("switch in %s: %s", vault, v)
		}
	}
	expect := func(when string, term terminal, want string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, term.base+"/accounts", nil)
		req.Header.Set("Authorization", "Bearer "+term.token)
		resp, err := (&http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
		must(err)
		defer resp.Body.Close()
		if b, _ := io.ReadAll(resp.Body); !strings.Contains(string(b), want) {
			t.Fatalf("%s: %s", when, b)
		}
	}
	const works, off, old = inetfake.CloudflareAccountID, "wrangler in Terminal is switched off", "this terminal has an old address"

	h.approve(1)
	must(h.eng.Setup(ctx))
	for _, vault := range []string{"dev", "prod"} {
		h.approve(1)
		_, err := h.eng.CreateVault(ctx, vault, vaults.Options{UnlockFor: 15 * time.Minute})
		must(err)
		unlock(vault)
		plan, err := h.eng.Plan(ctx, installer.Source{
			Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/wrangler"},
			Folder: &releases.LocalFolder{Dir: h.dist},
		}, vault, nil)
		must(err)
		h.approve(1)
		must(h.eng.Install(ctx, plan, installer.Choices{}, "Add Wrangler."))
	}
	event("dev", protocol.UIParams{Kind: protocol.UIClick, ID: "wrangler-sign-in"})
	must(h.inet.ApproveCloudflare())
	waitUntil(t, func() bool {
		v, err := h.eng.PluginView(ctx, "dev", "wrangler")
		return err == nil && strings.Contains(string(v), "Signed in to Cloudflare")
	})

	toggle("dev", true)
	first := open()
	expect("on", first, works)
	toggle("dev", true) // a click on a page that was not drawn again
	if now := open(); now != first {
		t.Fatal("switching on what is on changed the settings")
	}
	expect("on, clicked twice", first, works)
	must(h.eng.Lock("dev"))
	unlock("dev")
	expect("after a lock", first, works)
	must(h.eng.Close())
	h.start()
	unlock("dev")
	expect("after the app started again", first, works)

	toggle("dev", false)
	expect("off", first, off)
	must(h.eng.Lock("dev"))
	unlock("dev")
	expect("off, after a lock", first, off)
	toggle("dev", true)
	second := open()
	expect("on again", second, works)
	expect("the earlier settings", first, old)

	// prod has a switch of its own. It is not signed in, and with dev open
	// by name comes after it.
	unlock("prod")
	toggle("prod", true)
	if open() != second {
		t.Fatal("another vault's switch changed the settings")
	}
	expect("on in both", second, works)
	must(h.eng.SetVaultOrder(ctx, []string{"prod", "dev"}))
	expect("prod first", second, "not signed in to Cloudflare in vault prod")
	must(h.eng.Lock("prod"))
	expect("prod locked", second, works)
	unlock("prod")
	toggle("prod", false)
	expect("prod off", second, works)
	toggle("dev", false)
	expect("off in both", second, off)
}
