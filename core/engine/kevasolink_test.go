//go:build fakes

package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// No plugin.wasm reaches what makes an invite: not its own daemon's side of it,
// and the app only as the official Kevaso plugin.
func TestKevasoLinkIsTheApps(t *testing.T) {
	r := newKevasoRig(t)
	ctx := context.Background()
	for _, plugin := range []string{"kevaso", "kevaso-admin"} {
		for _, method := range []string{"macSwitch", "grantInvite", "dropInvite", "signInWith", "cv/kevaso/v1/invite", "cv/kevaso/v1/invite-done"} {
			call, _ := protocol.NewRequest(protocol.NumberID(1), method, map[string]string{"id": "x"})
			req, _ := protocol.NewRequest(protocol.NumberID(1), protocol.MethodDaemon, protocol.DaemonParams{Daemon: "kvod", Call: call})
			raw, _ := r.e.hostDaemon(ctx, "work", plugin, req)
			if !strings.Contains(string(raw), "this call is the app's") {
				t.Errorf("%s of %s: %s", method, plugin, raw)
			}
		}
	}
	run := func(plugin, repo string) *pluginRun {
		return &pluginRun{manifest: &manifest.Manifest{ID: plugin, Repository: repo}, record: installer.Record{ID: plugin, Repository: repo}}
	}
	ask := func(plugin string, run *pluginRun, op string) string {
		req, _ := protocol.NewRequest(protocol.NumberID(1), "kevasoAdmin", map[string]string{"op": op, "cluster": "home", "user": "ann", "role": "viewer"})
		raw, _ := r.e.handleReq(ctx, "work", plugin, run.manifest, run, req)
		return string(raw)
	}
	const theirs = "github.com/example/kevaso"
	for _, op := range []string{"get", "signIn"} {
		for plugin, repo := range map[string]string{"kevaso": theirs, "kevaso-admin": manifest.OfficialRepository, "hello": manifest.OfficialRepository} {
			if got := ask(plugin, run(plugin, repo), op); !strings.Contains(got, "method not found") {
				t.Errorf("%s of %s from %s: %s", op, plugin, repo, got)
			}
		}
	}
	kevaso := run("kevaso", manifest.OfficialRepository)
	if got := ask("kevaso", kevaso, "get"); !strings.Contains(got, "vault is locked") {
		t.Errorf("locked: %s", got)
	}
	// Another plugin with Kevaso Admin's name is not asked: the session here
	// has no daemon to ask.
	r.e.mu.Lock()
	r.e.open = map[string]*session{"work": {plugins: map[string]*pluginRun{"kevaso": kevaso, "kevaso-admin": run("kevaso-admin", theirs)}}}
	r.e.mu.Unlock()
	if got := ask("kevaso", kevaso, "get"); !strings.Contains(got, `"clusters":[]`) {
		t.Errorf("not the official Kevaso Admin: %s", got)
	}
	if got := ask("kevaso", kevaso, "signIn"); !strings.Contains(got, "not signed in to that cluster") || len(r.asks) != 0 {
		t.Errorf("not the official Kevaso Admin: %s, %v", got, r.asks)
	}
	if got := ask("kevaso", kevaso, "invite"); !strings.Contains(got, "invalid kevasoAdmin params") {
		t.Errorf("another op: %s", got)
	}
}
