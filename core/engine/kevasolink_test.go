//go:build fakes

package engine

import (
	"context"
	"fmt"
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
	kvod := []string{"macSwitch", "grantInvite", "dropInvite", "signInWith", "signInOverSSH", "addressesOpen", "cv/kevaso/v1/invite", "cv/kevaso/v1/invite-done"}
	for plugin, methods := range map[string][]string{"kevaso": kvod, "kevaso-admin": kvod,
		"ssh": {"macSwitch", "grantLogin", "dropLogin", "cv/kevaso-admin/v1/login"}} {
		for _, method := range methods {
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

// The app starts a sign-in over SSH only for the official Kevaso Admin, and
// only with what the person has just typed in its form.
func TestKevasoSSHIsThePersons(t *testing.T) {
	r := newKevasoRig(t)
	ctx := context.Background()
	run := func(plugin, repo string) *pluginRun {
		return &pluginRun{manifest: &manifest.Manifest{ID: plugin, Repository: repo}, record: installer.Record{ID: plugin, Repository: repo}}
	}
	mine := run("kevaso-admin", manifest.OfficialRepository)
	ask := func(ctx context.Context, plugin string, run *pluginRun, op string) string {
		req, _ := protocol.NewRequest(protocol.NumberID(1), "kevasoSSH", map[string]string{"op": op, "address": "192.0.2.1", "key": "work", "name": ""})
		raw, _ := r.e.handleReq(ctx, "work", plugin, run.manifest, run, req)
		return string(raw)
	}
	for _, op := range []string{"get", "signIn"} {
		for plugin, repo := range map[string]string{"kevaso-admin": "github.com/example/kevaso", "kevaso": manifest.OfficialRepository, "ssh": manifest.OfficialRepository} {
			if got := ask(ctx, plugin, run(plugin, repo), op); !strings.Contains(got, "method not found") {
				t.Errorf("%s of %s from %s: %s", op, plugin, repo, got)
			}
		}
	}
	if got := ask(ctx, "kevaso-admin", mine, "signIn"); !strings.Contains(got, "vault is locked") {
		t.Errorf("locked: %s", got)
	}
	r.e.mu.Lock()
	r.e.open = map[string]*session{"work": {plugins: map[string]*pluginRun{"kevaso-admin": mine, "ssh": run("ssh", "github.com/example/ssh")}}}
	r.e.mu.Unlock()
	if got := ask(ctx, "kevaso-admin", mine, "get"); !strings.Contains(got, `"keys":[]`) {
		t.Errorf("another SSH plugin: %s", got)
	}
	typed := func(kind protocol.UIKind, form, address, key string) context.Context {
		ev := protocol.UIParams{Kind: kind, ID: form, Values: map[string]protocol.UIValue{}}
		for id, s := range map[string]string{kevasoSSHAddress: address, kevasoSSHKey: key} {
			ev.Values[id], _ = protocol.NewStringValue(s)
		}
		return context.WithValue(ctx, typedKey{}, ev)
	}
	for name, ctx := range map[string]context.Context{
		"nothing typed":   ctx,
		"another address": typed(protocol.UISubmit, kevasoSSHForm, "192.0.2.2", "work"),
		"another key":     typed(protocol.UISubmit, kevasoSSHForm, "192.0.2.1", "home"),
		"another form":    typed(protocol.UISubmit, "kevaso-admin-other", "192.0.2.1", "work"),
		"a click":         typed(protocol.UIClick, kevasoSSHForm, "192.0.2.1", "work"),
	} {
		if got := ask(ctx, "kevaso-admin", mine, "signIn"); !strings.Contains(got, "not what was typed") {
			t.Errorf("%s: %s", name, got)
		}
	}
	// The same, typed: it goes on, to a key that is not there.
	if got := ask(typed(protocol.UISubmit, kevasoSSHForm, "192.0.2.1", "work"), "kevaso-admin", mine, "signIn"); !strings.Contains(got, "does not have that key") || len(r.asks) != 0 {
		t.Errorf("typed: %s, %v", got, r.asks)
	}
}

func TestKevasoSSHTarget(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1": "root 192.0.2.1 22", "admin@192.0.2.1:2222": "admin 192.0.2.1 2222", "CP.example.com": "root cp.example.com 22",
		"": "", "root@": "", "@192.0.2.1": "", "a@b@192.0.2.1": "", "192.0.2.1:": "", "192.0.2.1:99999": "", "::1": "", "[2001:db8::1]:22": "", "-x@192.0.2.1": "", "192.0.2.1 -x": "", "127.0.0.1": "", "0x7f.1": "", "https://192.0.2.1": "",
	} {
		user, host, port, err := kevasoSSHTarget(in)
		if got := fmt.Sprintf("%s %s %d", user, host, port); (err == nil) != (want != "") || err == nil && got != want {
			t.Errorf("%q: %s, %v", in, got, err)
		}
	}
}
