//go:build fakes

package rules_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/spec/manifest"
)

const sum = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func kevasoManifest(t *testing.T) *manifest.Manifest { return addressManifest(t, "kevaso", "Kevaso") }

func addressManifest(t *testing.T, id, name string) *manifest.Manifest {
	t.Helper()
	m, err := manifest.Parse([]byte(`manifest: 1
id: ` + id + `
name: ` + name + `
version: "0.1.0"
protocol: cv.plugin.v1
author: credential-vault
repository: github.com/dlebee/credential-vault
daemons:
  kvod: {}
networkRules:
  dynamic: true
assets:
  plugin.wasm: "` + sum + `"
  kvod-linux-arm64: "` + sum + `"
`))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAskAddresses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.installSamples(t)
	if err := h.s.ApplyInstall("prod", kevasoManifest(t), nil); err != nil {
		t.Fatal(err)
	}
	ask := func(hosts ...string) ([]string, error) {
		return h.s.AskAddresses(ctx, "prod", "kevaso", "kvod", hosts, "Sign in to a cluster")
	}
	allowed := func(host string, port int) rules.Decision {
		t.Helper()
		d, err := h.s.Allowed("prod", "kevaso", "kvod", host, port)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}

	// Nobody else gets one, by any way in.
	for _, host := range []string{"10.1.2.3:6443", "8.8.8.8"} {
		if _, err := h.s.AskMany(ctx, "prod", "kevaso", "kvod", []string{host}, "x", nil); !errors.Is(err, rules.ErrIP) {
			t.Fatalf("AskMany %s: %v", host, err)
		}
		if _, err := h.s.Add(ctx, "prod", rules.AddRequest{Host: host}); !errors.Is(err, rules.ErrIP) {
			t.Fatalf("Add %s: %v", host, err)
		}
		if err := h.s.Unblock(ctx, "prod", host+":1"); err == nil {
			t.Fatalf("Unblock %s", host)
		}
	}
	// Addresses that are never one cluster's, and every other spelling.
	for _, host := range []string{"127.0.0.1:6443", "127.1:6443", "0.0.0.0:6443", "169.254.169.254:80", "224.0.0.1:1", "255.255.255.255:1", "240.0.0.1:1",
		"010.1.2.3:6443", "0x0a.1.2.3:6443", "10.1.2:6443", "167838211:6443", "10.1.2.3.4:6443", "[::1]:6443", "[fd12::1]:6443", "::ffff:10.1.2.3", "10.1.2.3:0", "10.1.2.3:06443", "10.1.2.3:70000", "10.1.2.3/8:6443", "*.1.2.3:6443"} {
		if _, err := ask(host); err == nil {
			t.Fatalf("%s was taken", host)
		}
	}
	if n := len(h.bio.Requests()); n != 0 {
		t.Fatalf("%d prompts for refused hosts", n)
	}

	if err := h.bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if _, err := ask("10.1.2.3:6443"); !errors.Is(err, rules.ErrNotApproved) || allowed("10.1.2.3", 6443).Allow {
		t.Fatalf("cancelled: %v", err)
	}
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	added, err := ask("10.1.2.3:6443", "cp.example.com:6443")
	if err != nil || !slices.Equal(added, []string{"10.1.2.3:6443", "cp.example.com:6443"}) {
		t.Fatalf("%v %v", added, err)
	}
	reqs := h.bio.Requests()
	if text := reqs[len(reqs)-1].Reason; !strings.Contains(text, "10.1.2.3:6443") {
		t.Fatalf("the prompt does not name the address: %q", text)
	}
	if d := allowed("10.1.2.3", 6443); !d.Allow || d.Rule.Host != "10.1.2.3:6443" {
		t.Fatalf("%+v", d)
	}
	for _, c := range []struct {
		host string
		port int
	}{{"10.1.2.3", 443}, {"10.1.2.4", 6443}, {"010.1.2.3", 6443}, {"10.1.515", 6443}, {"167838211", 6443}, {"::ffff:10.1.2.3", 6443}, {"a.10.1.2.3", 6443}} {
		if d := allowed(c.host, c.port); d.Allow {
			t.Fatalf("%s:%d: %+v", c.host, c.port, d)
		}
	}

	// Blocking works on it, and dropping takes it away without a prompt.
	if err := h.s.Block("prod", "10.1.2.3:6443"); err != nil || allowed("10.1.2.3", 6443).Allow {
		t.Fatalf("block: %v", err)
	}
	if _, err := ask("10.1.2.3:6443"); !errors.Is(err, rules.ErrBlocked) {
		t.Fatalf("ask for a blocked address: %v", err)
	}
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := h.s.Unblock(ctx, "prod", "10.1.2.3:6443"); err != nil || !allowed("10.1.2.3", 6443).Allow {
		t.Fatalf("unblock: %v", err)
	}
	// An update keeps it. A removal does not: the next install asks again.
	if err := h.s.ReplacePlugin("prod", "kevaso"); err != nil {
		t.Fatal(err)
	}
	if d, err := h.s.Allowed("prod", "git", "proxy", "10.1.2.3", 6443); err != nil || d.Allow {
		t.Fatalf("between two versions: %+v %v", d, err)
	}
	install := func() {
		t.Helper()
		if err := h.s.ApplyInstall("prod", kevasoManifest(t), nil); err != nil {
			t.Fatal(err)
		}
	}
	install()
	if !allowed("10.1.2.3", 6443).Allow {
		t.Fatal("an update dropped the address")
	}
	if err := h.s.RemovePlugin("prod", "kevaso"); err != nil {
		t.Fatal(err)
	}
	install()
	if allowed("10.1.2.3", 6443).Allow || !allowed("cp.example.com", 6443).Allow {
		t.Fatal("after a removal: the address stayed, or the name went")
	}
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if _, err := ask("10.1.2.3:6443"); err != nil {
		t.Fatal(err)
	}
	if got, err := h.s.DropAsked("prod", "kevaso", []string{"10.1.2.3:6443"}); err != nil || len(got) != 1 || allowed("10.1.2.3", 6443).Allow {
		t.Fatalf("drop: %v %v", got, err)
	}
}

// Two Kevaso plugins in one vault, signed in to one cluster: each asks, and
// each lets go of the address for itself.
func TestAskAddressesOfBothPlugins(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.installSamples(t)
	if err := errors.Join(h.s.ApplyInstall("prod", kevasoManifest(t), nil), h.s.ApplyInstall("prod", addressManifest(t, "kevaso-admin", "Kevaso Admin"), nil)); err != nil {
		t.Fatal(err)
	}
	hosts := []string{"10.1.2.3:6443", "cp.example.com:6443"}
	for i, plugin := range []string{"kevaso", "kevaso-admin", "kevaso-admin", "kevaso"} {
		if i < 2 {
			if err := h.bio.Script(biometric.Approved); err != nil {
				t.Fatal(err)
			}
		}
		added, err := h.s.AskAddresses(ctx, "prod", plugin, "kvod", hosts, "Sign in to a cluster")
		if err != nil || len(added) != []int{2, 2, 0, 0}[i] {
			t.Fatalf("%d, %s: %v %v", i, plugin, added, err)
		}
	}
	if n := len(h.bio.Requests()); n != 2 {
		t.Fatalf("%d prompts", n)
	}
	open := func() bool {
		d, err := h.s.Allowed("prod", "kevaso-admin", "kvod", "10.1.2.3", 6443)
		return err == nil && d.Allow
	}
	if _, err := h.s.DropAsked("prod", "kevaso", hosts); err != nil || !open() {
		t.Fatalf("the other plugin's sign-out closed the address: %v", err)
	}
	if _, err := h.s.DropAsked("prod", "kevaso-admin", hosts); err != nil || open() {
		t.Fatalf("still open: %v", err)
	}
}

func TestShareAddresses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.installSamples(t)
	if err := errors.Join(h.s.ApplyInstall("prod", kevasoManifest(t), nil), h.s.ApplyInstall("prod", addressManifest(t, "kevaso-admin", "Kevaso Admin"), nil)); err != nil {
		t.Fatal(err)
	}
	hosts := []string{"10.1.2.3:6443", "cp.example.com:6443"}
	share := func(from, to string, hosts ...string) ([]string, error) {
		return h.s.ShareAddresses("prod", from, to, "kvod", hosts, "Sign in with Kevaso Admin")
	}
	if got, err := share("kevaso-admin", "kevaso", hosts...); err == nil {
		t.Fatalf("shared what nobody approved: %v", got)
	}
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.AskAddresses(ctx, "prod", "kevaso-admin", "kvod", hosts, "Sign in to a cluster"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []func() ([]string, error){
		func() ([]string, error) { return share("kevaso-admin", "kevaso", hosts[0], "10.9.9.9:6443") },
		func() ([]string, error) { return share("kevaso-admin", "hello", hosts...) },
		func() ([]string, error) { return share("hello", "kevaso", hosts...) },
		func() ([]string, error) { return share("kevaso-admin", "kevaso-admin", hosts...) },
		func() ([]string, error) { return share("kevaso-admin", "kevaso") },
	} {
		if got, err := bad(); err == nil {
			t.Errorf("shared %v", got)
		}
	}
	for i, want := range []int{2, 0} {
		if got, err := share("kevaso-admin", "kevaso", hosts...); err != nil || len(got) != want {
			t.Fatalf("%d: %v %v", i, got, err)
		}
	}
	if n := len(h.bio.Requests()); n != 1 {
		t.Fatalf("%d prompts", n)
	}
	open := func() bool {
		d, err := h.s.Allowed("prod", "kevaso", "kvod", "10.1.2.3", 6443)
		return err == nil && d.Allow
	}
	if _, err := h.s.DropAsked("prod", "kevaso-admin", hosts); err != nil || !open() {
		t.Fatalf("the administrator's sign-out closed the address: %v", err)
	}
	if _, err := h.s.DropAsked("prod", "kevaso", hosts); err != nil || open() {
		t.Fatalf("still open: %v", err)
	}
}

func TestAllowAddresses(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installSamples(t)
	if err := h.s.ApplyInstall("prod", addressManifest(t, "kevaso-admin", "Kevaso Admin"), nil); err != nil {
		t.Fatal(err)
	}
	allow := func(plugin string, hosts ...string) ([]string, error) {
		return h.s.AllowAddresses("prod", plugin, "kvod", hosts, "Sign in over SSH")
	}
	if _, err := allow("kevaso-admin", "blocked.example.com:6443"); err != nil {
		t.Fatal(err)
	}
	if err := h.s.Block("prod", "blocked.example.com:6443"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{{"hello", "10.1.2.3:6443"}, {"kevaso", "10.1.2.3:6443"}, {"kevaso-admin"}, {"kevaso-admin", "127.0.0.1:6443"}, {"kevaso-admin", "*.example.com:6443"}, {"kevaso-admin", "10.1.2.3:6443", "blocked.example.com:6443"}} {
		if got, err := allow(bad[0], bad[1:]...); err == nil {
			t.Errorf("%v: %v", bad, got)
		}
	}
	if d, _ := h.s.Allowed("prod", "kevaso-admin", "kvod", "10.1.2.3", 6443); d.Allow {
		t.Fatal("a refused list opened something")
	}
	for i, want := range []int{1, 0} {
		if got, err := allow("kevaso-admin", "10.1.2.3:6443"); err != nil || len(got) != want {
			t.Fatalf("%d: %v %v", i, got, err)
		}
	}
	if d, _ := h.s.Allowed("prod", "kevaso-admin", "kvod", "10.1.2.3", 6443); !d.Allow || len(h.bio.Requests()) != 0 {
		t.Fatalf("%+v, %d prompts", d, len(h.bio.Requests()))
	}
}
