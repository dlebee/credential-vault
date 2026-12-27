//go:build fakes

package rules_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	fakebio "github.com/dlebee/credential-vault/core/fakes/biometric"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/spec/manifest"
)

func TestKindsAndAllowed(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installSamples(t)

	list := h.list(t, "prod")
	gitHub := findRule(t, list, "github.com:443")
	if gitHub.Kind != rules.Fixed || gitHub.How != "At install" || gitHub.Blocked {
		t.Fatalf("github.com = %+v", gitHub)
	}
	if !reflect.DeepEqual(gitHub.Plugins, []string{"git", "github-cli"}) {
		t.Fatalf("github.com plugins = %v", gitHub.Plugins)
	}
	api := findRule(t, list, "api.github.com:443")
	if api.Kind != rules.Fixed || !reflect.DeepEqual(api.Plugins, []string{"github-cli"}) {
		t.Fatalf("api.github.com = %+v", api)
	}
	gitlab := findRule(t, list, "gitlab.example.com:443")
	if gitlab.Kind != rules.Variable || gitlab.How != "Your value: Git hosts this vault serves" {
		t.Fatalf("gitlab = %+v", gitlab)
	}
	if !reflect.DeepEqual(gitlab.Plugins, []string{"git"}) {
		t.Fatalf("gitlab plugins = %v", gitlab.Plugins)
	}
	wild := findRule(t, list, "*.visualstudio.com:443")
	if wild.Kind != rules.Variable || !reflect.DeepEqual(wild.Plugins, []string{"git"}) {
		t.Fatalf("wildcard = %+v", wild)
	}

	allow := func(plugin, daemon, host string, port int, want bool, reason string) {
		t.Helper()
		d, err := h.s.Allowed("prod", plugin, daemon, host, port)
		if err != nil {
			t.Fatalf("Allowed %s %s %s:%d: %v", plugin, daemon, host, port, err)
		}
		if d.Allow != want || d.Reason != reason {
			t.Fatalf("Allowed %s %s %s:%d = allow %v %q, want %v %q", plugin, daemon, host, port, d.Allow, d.Reason, want, reason)
		}
	}
	allow("git", "proxy", "gitlab.example.com", 443, true, "allowed by gitlab.example.com:443")
	allow("git", "agent", "gitlab.example.com", 443, true, "allowed by gitlab.example.com:443")
	allow("git", "proxy", "GitHub.COM", 443, true, "allowed by github.com:443")
	allow("github-cli", "cli", "api.github.com", 443, true, "allowed by api.github.com:443")
	// Rules are defined by plugins and applied vault-wide: git's host
	// lets github-cli's daemon connect too.
	allow("github-cli", "cli", "gitlab.example.com", 443, true, "allowed by gitlab.example.com:443")
	allow("git", "proxy", "dev.visualstudio.com", 443, true, "allowed by *.visualstudio.com:443")
	allow("git", "proxy", "a.b.visualstudio.com", 443, true, "allowed by *.visualstudio.com:443")
	allow("git", "proxy", "visualstudio.com", 443, false, "no matching rule")
	allow("git", "proxy", "dev.visualstudio.com", 80, false, "no matching rule")
	allow("git", "proxy", "dev.visualstudio.com.evil.com", 443, false, "no matching rule")
	allow("github-cli", "cli", "dev.visualstudio.com", 443, true, "allowed by *.visualstudio.com:443")
	allow("git", "nope", "github.com", 443, false, `daemon "nope" is not part of git`)
	allow("git", "proxy", "8.8.8.8", 443, false, "IP addresses never match a name rule")
	allow("git", "proxy", "127.1", 443, false, "IP addresses never match a name rule")
	allow("git", "proxy", "0177.0.0.1", 443, false, "IP addresses never match a name rule")
	allow("git", "proxy", "10.0.0.010", 443, false, "IP addresses never match a name rule")
	allow("git", "proxy", "1.2.3.4.5", 443, false, "IP addresses never match a name rule")
	allow("git", "proxy", "*.1.2.3", 443, false, "IP addresses never match a name rule")
	allow("git", "proxy", "0x7f.0x0.0x0.0x1", 443, false, "IP addresses never match a name rule")
	allow("missing", "cli", "github.com", 443, false, "plugin is not installed")

	if _, err := h.s.Allowed("prod", "git", "proxy", "github.com", 0); err == nil {
		t.Fatal("port 0 should be an error")
	}
	if _, err := h.s.Allowed("no/such", "git", "proxy", "github.com", 443); err == nil {
		t.Fatal("bad vault should be an error")
	}
	empty, err := h.s.List("other")
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("unknown vault = %v %v", empty, err)
	}
}

func TestAsk(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installSamples(t)
	ctx := context.Background()

	t.Run("refused without prompting", func(t *testing.T) {
		tests := []struct {
			name                 string
			plugin, daemon, host string
			reason               string
			want                 error
			contains             string
		}{
			{name: "not dynamic", plugin: "github-cli", daemon: "cli", host: "example.com", reason: "need it", want: rules.ErrNotDynamic},
			{name: "shell", plugin: "shell", daemon: "term", host: "example.com", reason: "need it", want: rules.ErrNotDynamic},
			{name: "ip", plugin: "kubernetes", daemon: "kubed", host: "8.8.8.8", reason: "need it", want: rules.ErrIP},
			{name: "ip with port", plugin: "kubernetes", daemon: "kubed", host: "8.8.8.8:443", reason: "need it", want: rules.ErrIP},
			{name: "short ipv4", plugin: "kubernetes", daemon: "kubed", host: "127.1:443", reason: "need it", want: rules.ErrIP},
			{name: "octal ipv4", plugin: "kubernetes", daemon: "kubed", host: "0177.0.0.1:443", reason: "need it", want: rules.ErrIP},
			{name: "padded octal", plugin: "kubernetes", daemon: "kubed", host: "10.0.0.010:443", reason: "need it", want: rules.ErrIP},
			{name: "five numeric labels", plugin: "kubernetes", daemon: "kubed", host: "1.2.3.4.5:443", reason: "need it", want: rules.ErrIP},
			{name: "numeric wildcard", plugin: "kubernetes", daemon: "kubed", host: "*.1.2.3:443", reason: "need it", want: rules.ErrIP},
			{name: "hex labels", plugin: "kubernetes", daemon: "kubed", host: "0x7f.0x0.0x0.0x1:443", reason: "need it", want: rules.ErrIP},
			{name: "hex wildcard", plugin: "kubernetes", daemon: "kubed", host: "*.0x7f.0x1:443", reason: "need it", want: rules.ErrIP},
			{name: "wildcard", plugin: "kubernetes", daemon: "kubed", host: "*.example.com", reason: "need it", contains: "concrete"},
			{name: "url", plugin: "kubernetes", daemon: "kubed", host: "https://example.com", reason: "need it", contains: "not a host"},
			{name: "empty reason", plugin: "kubernetes", daemon: "kubed", host: "ok.example.com", reason: "", contains: "reason is empty"},
			{name: "missing plugin", plugin: "nope", daemon: "cli", host: "ok.example.com", reason: "need it", want: rules.ErrNotInstalled},
			{name: "missing daemon", plugin: "kubernetes", daemon: "nope", host: "ok.example.com", reason: "need it", want: rules.ErrUnknownDaemon},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				beforeQ := h.bio.Queued()
				beforeN := len(h.bio.Requests())
				_, err := h.s.Ask(ctx, "prod", tt.plugin, tt.daemon, tt.host, tt.reason)
				if err == nil {
					t.Fatal("expected an error")
				}
				if tt.want != nil && !errors.Is(err, tt.want) {
					t.Fatalf("error = %v, want %v", err, tt.want)
				}
				if tt.contains != "" && !stringsContains(err.Error(), tt.contains) {
					t.Fatalf("error = %v, want text %q", err, tt.contains)
				}
				if h.bio.Queued() != beforeQ || len(h.bio.Requests()) != beforeN {
					t.Fatalf("prompted: queue %d requests %+v", h.bio.Queued(), h.bio.Requests())
				}
			})
		}
	})

	t.Run("cancel", func(t *testing.T) {
		if err := h.bio.Script(biometric.Cancelled); err != nil {
			t.Fatal(err)
		}
		_, err := h.s.Ask(ctx, "prod", "kubernetes", "kubed", "cancel.example.com", "Allow cluster cancel")
		if !errors.Is(err, rules.ErrNotApproved) || !stringsContains(err.Error(), "cancelled") {
			t.Fatalf("error = %v", err)
		}
		if _, ok := findOptional(h.list(t, "prod"), "cancel.example.com:443"); ok {
			t.Fatal("cancelled ask stored a rule")
		}
		if n := countKind(t, h.log, rules.EventAsk); n != 0 {
			t.Fatalf("ask audit entries = %d", n)
		}
	})

	t.Run("approve and default port", func(t *testing.T) {
		if err := h.bio.Script(biometric.Approved); err != nil {
			t.Fatal(err)
		}
		got, err := h.s.Ask(ctx, "prod", "kubernetes", "kubed", "aks.example.com", "Allow cluster aks")
		if err != nil {
			t.Fatal(err)
		}
		if got.Host != "aks.example.com:443" || got.Kind != rules.Asked || got.Blocked {
			t.Fatalf("rule = %+v", got)
		}
		if got.How != "Touch ID, 19 Dec 2026 00:51 UTC" {
			t.Fatalf("how = %q", got.How)
		}
		if !reflect.DeepEqual(got.Plugins, []string{"kubernetes"}) {
			t.Fatalf("plugins = %v", got.Plugins)
		}
		reqs := h.bio.Requests()
		last := reqs[len(reqs)-1]
		if last.Vault != "prod" || !stringsContains(last.Reason, "aks.example.com:443") || !stringsContains(last.Reason, "Allow cluster aks") {
			t.Fatalf("prompt = %+v", reqs)
		}
		d, err := h.s.Allowed("prod", "kubernetes", "kubed", "aks.example.com", 443)
		if err != nil || !d.Allow || d.Rule == nil || d.Rule.Kind != rules.Asked {
			t.Fatalf("allowed = %+v %v", d, err)
		}
		rows, err := h.log.Query(audit.Filter{Kind: rules.EventAsk}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].Plugin != "kubernetes" || rows[0].Fields["host"] != "aks.example.com:443" || rows[0].Fields["reason"] != "Allow cluster aks" {
			t.Fatalf("audit = %+v", rows)
		}
	})

	t.Run("explicit port and already allowed", func(t *testing.T) {
		if err := h.bio.Script(biometric.Approved, biometric.Approved); err != nil {
			t.Fatal(err)
		}
		got, err := h.s.Ask(ctx, "prod", "kubernetes", "kubed", "aks.example.com:6443", "Allow cluster port")
		if err != nil {
			t.Fatal(err)
		}
		if got.Host != "aks.example.com:6443" {
			t.Fatalf("host = %s", got.Host)
		}
		shown := len(h.bio.Requests())
		again, err := h.s.Ask(ctx, "prod", "kubernetes", "kubed", "aks.example.com:6443", "Allow cluster port")
		if err != nil {
			t.Fatal(err)
		}
		if again.Host != got.Host || len(h.bio.Requests()) != shown {
			t.Fatalf("second ask prompted or changed the rule: %+v prompts %d", again, len(h.bio.Requests()))
		}
		if h.bio.Queued() != 1 {
			t.Fatalf("second ask consumed an approval, queued = %d", h.bio.Queued())
		}
	})

	t.Run("blocked does not prompt", func(t *testing.T) {
		if err := h.s.Block("prod", "aks.example.com:443"); err != nil {
			t.Fatal(err)
		}
		if err := h.bio.Script(biometric.Approved); err != nil {
			t.Fatal(err)
		}
		before := h.bio.Queued()
		shown := len(h.bio.Requests())
		_, err := h.s.Ask(ctx, "prod", "kubernetes", "kubed", "aks.example.com", "again")
		if !errors.Is(err, rules.ErrBlocked) {
			t.Fatalf("error = %v", err)
		}
		if h.bio.Queued() != before || len(h.bio.Requests()) != shown {
			t.Fatal("blocked host prompted")
		}
		d, err := h.s.Allowed("prod", "kubernetes", "kubed", "aks.example.com", 443)
		if err != nil || d.Allow || d.Reason != "blocked by aks.example.com:443" {
			t.Fatalf("allowed = %+v %v", d, err)
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if err := h.bio.Script(biometric.Approved); err != nil {
			t.Fatal(err)
		}
		before := h.bio.Queued()
		shown := len(h.bio.Requests())
		_, err := h.s.Ask(cctx, "prod", "kubernetes", "kubed", "late.example.com", "too late")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v", err)
		}
		if h.bio.Queued() != before || len(h.bio.Requests()) != shown {
			t.Fatal("cancelled context prompted or consumed the queue")
		}
	})
}

func TestBlockUnblock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tests := []struct {
		name        string
		result      biometric.Result
		wantErr     error
		wantBlocked bool
	}{
		{name: "approve", result: biometric.Approved, wantBlocked: false},
		{name: "cancel", result: biometric.Cancelled, wantErr: rules.ErrNotApproved, wantBlocked: true},
		{name: "timeout", result: biometric.TimedOut, wantErr: rules.ErrNotApproved, wantBlocked: true},
		{name: "unavailable", result: biometric.Unavailable, wantErr: rules.ErrNotApproved, wantBlocked: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			if err := h.s.ApplyInstall("prod", sampleManifest(t, "github-cli.cvplugin.yaml"), nil); err != nil {
				t.Fatal(err)
			}
			h.clk.set(h.clk.now().Add(time.Minute))
			if err := h.s.Block("prod", "GitHub.com:443"); err != nil {
				t.Fatal(err)
			}
			if err := h.s.Block("prod", "github.com:443"); err != nil {
				t.Fatal(err)
			}
			if n := countKind(t, h.log, rules.EventBlock); n != 1 {
				t.Fatalf("block audit = %d", n)
			}
			got := findRule(t, h.list(t, "prod"), "github.com:443")
			if !got.Blocked || got.Kind != rules.Fixed || !stringsContains(got.How, "You blocked it, ") {
				t.Fatalf("blocked rule = %+v", got)
			}
			if !stringsContains(got.How, "19 Dec 2026 00:52 UTC") {
				t.Fatalf("block how = %q", got.How)
			}
			api := findRule(t, h.list(t, "prod"), "api.github.com:443")
			if api.Blocked {
				t.Fatal("block removed or spread to another rule")
			}

			if err := h.bio.Script(tt.result); err != nil {
				t.Fatal(err)
			}
			err := h.s.Unblock(ctx, "prod", "github.com:443")
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("unblock error = %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			got = findRule(t, h.list(t, "prod"), "github.com:443")
			if got.Blocked != tt.wantBlocked {
				t.Fatalf("blocked = %v, want %v (%+v)", got.Blocked, tt.wantBlocked, got)
			}
			if !tt.wantBlocked && got.How != "At install" {
				t.Fatalf("restored how = %q", got.How)
			}
			reqs := h.bio.Requests()
			if len(reqs) != 1 || reqs[0].Vault != "prod" || !stringsContains(reqs[0].Reason, "Let vault prod reach github.com:443 again (unblock)") {
				t.Fatalf("prompt = %+v", reqs)
			}
			if tt.wantBlocked && countKind(t, h.log, rules.EventUnblock) != 0 {
				t.Fatal("failed unblock was audited")
			}
			if !tt.wantBlocked && countKind(t, h.log, rules.EventUnblock) != 1 {
				t.Fatal("unblock was not audited")
			}
		})
	}

	t.Run("no prompt when it is not a block", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		if err := h.s.ApplyInstall("prod", sampleManifest(t, "github-cli.cvplugin.yaml"), nil); err != nil {
			t.Fatal(err)
		}
		if err := h.bio.Script(biometric.Approved); err != nil {
			t.Fatal(err)
		}
		if err := h.s.Unblock(ctx, "prod", "github.com:443"); !errors.Is(err, rules.ErrNotBlocked) {
			t.Fatalf("unblock = %v", err)
		}
		if err := h.s.Unblock(ctx, "prod", "missing.example.com:443"); !errors.Is(err, rules.ErrNoRule) {
			t.Fatalf("missing = %v", err)
		}
		if err := h.s.Block("prod", "8.8.8.8:443"); !errors.Is(err, rules.ErrIP) {
			t.Fatalf("ip = %v", err)
		}
		if err := h.s.Block("prod", "*.com:443"); err == nil {
			t.Fatal("wildcard tld was accepted")
		}
		if len(h.bio.Requests()) != 0 || h.bio.Queued() != 1 {
			t.Fatal("a prompt was shown")
		}
	})
}

func TestSetVariable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("recompute", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installSamples(t)
		if err := h.bio.Script(biometric.Approved); err != nil {
			t.Fatal(err)
		}
		err := h.s.SetVariable(ctx, "prod", "git", "hosts", []string{"gitlab.example.com", "github.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		list := h.list(t, "prod")
		if _, ok := findOptional(list, "*.visualstudio.com:443"); ok {
			t.Fatal("old variable rule still present")
		}
		gh := findRule(t, list, "github.com:443")
		if gh.Kind != rules.Fixed || !reflect.DeepEqual(gh.Plugins, []string{"github-cli"}) {
			t.Fatalf("shared host = %+v", gh)
		}
		gl := findRule(t, list, "gitlab.example.com:443")
		if gl.Kind != rules.Variable || !reflect.DeepEqual(gl.Plugins, []string{"git"}) {
			t.Fatalf("kept variable = %+v", gl)
		}
		custom := findRule(t, list, "github.example.com:443")
		if custom.Kind != rules.Variable || custom.How != "Your value: Git hosts this vault serves" {
			t.Fatalf("new variable = %+v", custom)
		}
		reqs := h.bio.Requests()
		if len(reqs) != 1 {
			t.Fatalf("prompts = %+v", reqs)
		}
		for _, text := range []string{"Change Git variable hosts in vault prod.", "The vault may then reach github.example.com:443", "Git no longer needs ", "github.com:443 (stays in the vault)", "*.visualstudio.com:443"} {
			if !stringsContains(reqs[0].Reason, text) {
				t.Fatalf("reason %q missing %q", reqs[0].Reason, text)
			}
		}
		rows, err := h.log.Query(audit.Filter{Kind: rules.EventVariable, Plugin: "git"}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || !stringsContains(rows[0].Fields["added"], "github.example.com:443") || !stringsContains(rows[0].Fields["removed"], "github.com:443") {
			t.Fatalf("audit = %+v", rows)
		}
		api := findRule(t, list, "api.github.com:443")
		if api.Kind != rules.Fixed {
			t.Fatal("another plugin's fixed rule changed")
		}
	})

	t.Run("cancel", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installGit(t)
		before := h.list(t, "prod")
		if err := h.bio.Script(biometric.Cancelled); err != nil {
			t.Fatal(err)
		}
		err := h.s.SetVariable(ctx, "prod", "git", "hosts", []string{"gitlab.com"})
		if !errors.Is(err, rules.ErrNotApproved) {
			t.Fatalf("error = %v", err)
		}
		if !reflect.DeepEqual(hostsOf(before), hostsOf(h.list(t, "prod"))) {
			t.Fatalf("rules changed: %v", hostsOf(h.list(t, "prod")))
		}
		if countKind(t, h.log, rules.EventVariable) != 0 {
			t.Fatal("cancelled variable change was audited")
		}
	})

	t.Run("same values do not prompt", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installGit(t)
		if err := h.bio.Script(biometric.Approved); err != nil {
			t.Fatal(err)
		}
		if err := h.s.SetVariable(ctx, "prod", "git", "hosts", []string{"github.com", "gitlab.example.com", "*.visualstudio.com"}); err != nil {
			t.Fatal(err)
		}
		if len(h.bio.Requests()) != 0 || h.bio.Queued() != 1 {
			t.Fatal("identical values prompted")
		}
	})

	t.Run("blocked host stays blocked", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installGit(t)
		if err := h.s.Block("prod", "gitlab.example.com:443"); err != nil {
			t.Fatal(err)
		}
		if err := h.bio.Script(biometric.Approved); err != nil {
			t.Fatal(err)
		}
		if err := h.s.SetVariable(ctx, "prod", "git", "hosts", []string{"github.com"}); err != nil {
			t.Fatal(err)
		}
		got := findRule(t, h.list(t, "prod"), "gitlab.example.com:443")
		if !got.Blocked || len(got.Plugins) != 0 {
			t.Fatalf("blocked leftover = %+v", got)
		}
		if !stringsContains(h.bio.Requests()[0].Reason, "gitlab.example.com:443 (stays blocked)") {
			t.Fatalf("reason = %q", h.bio.Requests()[0].Reason)
		}
		d, err := h.s.Allowed("prod", "git", "proxy", "gitlab.example.com", 443)
		if err != nil || d.Allow {
			t.Fatalf("blocked host allowed: %+v %v", d, err)
		}
		if err := h.bio.Script(biometric.Approved); err != nil {
			t.Fatal(err)
		}
		if err := h.s.SetVariable(ctx, "prod", "git", "hosts", []string{"github.com", "gitlab.example.com"}); err != nil {
			t.Fatal(err)
		}
		got = findRule(t, h.list(t, "prod"), "gitlab.example.com:443")
		if !got.Blocked || !reflect.DeepEqual(got.Plugins, []string{"git"}) {
			t.Fatalf("readded blocked host = %+v", got)
		}
	})

	t.Run("bad value does not prompt", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installGit(t)
		if err := h.bio.Script(biometric.Approved); err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{"8.8.8.8", "127.1", "0177.0.0.1", "10.0.0.010", "1.2.3.4.5", "*.1.2.3", "0x7f.0x0.0x0.0x1", "*.0x7f.0x1"} {
			err := h.s.SetVariable(ctx, "prod", "git", "hosts", []string{host})
			if host == "8.8.8.8" {
				if err == nil || len(h.bio.Requests()) != 0 || h.bio.Queued() != 1 {
					t.Fatalf("%s err=%v prompts=%v queued=%d", host, err, h.bio.Requests(), h.bio.Queued())
				}
				continue
			}
			if !errors.Is(err, rules.ErrIP) || len(h.bio.Requests()) != 0 || h.bio.Queued() != 1 {
				t.Fatalf("%s err=%v prompts=%v queued=%d", host, err, h.bio.Requests(), h.bio.Queued())
			}
		}
	})

	t.Run("numeric static rule", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		for _, host := range []string{"127.1:443", "0177.0.0.1:443", "10.0.0.010:443", "1.2.3.4.5:443", "*.1.2.3:443", "0x7f.0x0.0x0.0x1:443", "*.0x7f.0x1:443"} {
			err := h.s.ApplyInstall("prod", mustManifest(t, numericManifest(host)), nil)
			if !errors.Is(err, rules.ErrIP) {
				t.Fatalf("install %s: %v", host, err)
			}
			if h.bio.Queued() != 0 || len(h.bio.Requests()) != 0 {
				t.Fatalf("install %s prompted", host)
			}
		}
	})
}

func TestRemovePlugin(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installSamples(t)
	ctx := context.Background()
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.Ask(ctx, "prod", "kubernetes", "kubed", "aks.example.com", "Allow cluster aks"); err != nil {
		t.Fatal(err)
	}

	if err := h.s.RemovePlugin("prod", "github-cli"); err != nil {
		t.Fatal(err)
	}
	list := h.list(t, "prod")
	if _, ok := findOptional(list, "api.github.com:443"); ok {
		t.Fatal("fixed rule survived the plugin")
	}
	gh := findRule(t, list, "github.com:443")
	if gh.Kind != rules.Variable || !reflect.DeepEqual(gh.Plugins, []string{"git"}) || gh.How != "Your value: Git hosts this vault serves" {
		t.Fatalf("shared host after fixed plugin left = %+v", gh)
	}
	if _, ok := findOptional(list, "gitlab.example.com:443"); !ok {
		t.Fatal("git variable rule was removed with github-cli")
	}

	if err := h.s.RemovePlugin("prod", "git"); err != nil {
		t.Fatal(err)
	}
	list = h.list(t, "prod")
	if _, ok := findOptional(list, "github.com:443"); ok {
		t.Fatal("variable rule survived the plugin")
	}
	if _, ok := findOptional(list, "gitlab.example.com:443"); ok {
		t.Fatal("variable rule survived the plugin")
	}
	if _, ok := findOptional(list, "*.visualstudio.com:443"); ok {
		t.Fatal("wildcard variable survived the plugin")
	}
	asked := findRule(t, list, "aks.example.com:443")
	if asked.Kind != rules.Asked || !reflect.DeepEqual(asked.Plugins, []string{"kubernetes"}) {
		t.Fatalf("asked rule = %+v", asked)
	}

	if err := h.s.RemovePlugin("prod", "kubernetes"); err != nil {
		t.Fatal(err)
	}
	asked = findRule(t, h.list(t, "prod"), "aks.example.com:443")
	if asked.Kind != rules.Asked || !reflect.DeepEqual(asked.Plugins, []string{"kubernetes"}) {
		t.Fatalf("asked rule after removal = %+v", asked)
	}
	d, err := h.s.Allowed("prod", "kubernetes", "kubed", "aks.example.com", 443)
	if err != nil || d.Allow || d.Reason != "plugin is not installed" {
		t.Fatalf("allowed after removal = %+v %v", d, err)
	}
	if err := h.s.RemovePlugin("prod", "kubernetes"); !errors.Is(err, rules.ErrNotInstalled) {
		t.Fatalf("second remove = %v", err)
	}
	if err := h.s.ApplyInstall("prod", sampleManifest(t, "kubernetes.cvplugin.yaml"), nil); err != nil {
		t.Fatal(err)
	}
	d, err = h.s.Allowed("prod", "kubernetes", "kubed", "aks.example.com", 443)
	if err != nil || !d.Allow {
		t.Fatalf("reinstall should keep the asked host: %+v %v", d, err)
	}
}

func TestPersistence(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installSamples(t)
	ctx := context.Background()
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.Ask(ctx, "prod", "kubernetes", "kubed", "aks.example.com", "Allow cluster aks"); err != nil {
		t.Fatal(err)
	}
	if err := h.s.Block("prod", "api.github.com:443"); err != nil {
		t.Fatal(err)
	}
	before := h.list(t, "prod")

	path := filepath.Join(h.rulesDir, "prod.json")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %o", fi.Mode().Perm())
	}
	di, err := os.Stat(h.rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %o", di.Mode().Perm())
	}
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temp file left behind: %v", err)
	}

	s2, err := rules.Open(h.rulesDir, fakebio.New(), func(string) (*audit.Log, error) {
		return nil, errors.New("audit should not be called")
	}, rules.WithClock(h.clk.now))
	if err != nil {
		t.Fatal(err)
	}
	after, err := s2.List("prod")
	if err != nil {
		t.Fatal(err)
	}
	if !sameRules(before, after) {
		t.Fatalf("reopen = %+v\nwant %+v", after, before)
	}
	if err := s2.ApplyInstall("prod", sampleManifest(t, "github-cli.cvplugin.yaml"), nil); !errors.Is(err, rules.ErrInstalled) {
		t.Fatalf("reinstall = %v", err)
	}
}

func TestAuditFailureRollsBack(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if err := h.s.ApplyInstall("prod", sampleManifest(t, "github-cli.cvplugin.yaml"), nil); err != nil {
		t.Fatal(err)
	}
	h.failAudit.Store(true)
	err := h.s.Block("prod", "github.com:443")
	if err == nil || !stringsContains(err.Error(), "audit") {
		t.Fatalf("error = %v", err)
	}
	got := findRule(t, h.list(t, "prod"), "github.com:443")
	if got.Blocked {
		t.Fatal("block was kept after the audit failed")
	}
	if countKind(t, h.log, rules.EventBlock) != 0 {
		t.Fatal("audit recorded a block that was rolled back")
	}
}

func TestPromptReleasesTheLock(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if err := h.s.ApplyInstall("prod", sampleManifest(t, "kubernetes.cvplugin.yaml"), nil); err != nil {
		t.Fatal(err)
	}
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := h.bio.SetOnPrompt(func(biometric.Request) {
		if _, err := h.s.List("prod"); err != nil {
			t.Errorf("list during prompt: %v", err)
		}
		if err := h.s.RemovePlugin("prod", "kubernetes"); err != nil {
			t.Errorf("remove during prompt: %v", err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	_, err := h.s.Ask(context.Background(), "prod", "kubernetes", "kubed", "aks.example.com", "Allow cluster aks")
	if !errors.Is(err, rules.ErrNotInstalled) {
		t.Fatalf("error = %v", err)
	}
	if _, ok := findOptional(h.list(t, "prod"), "aks.example.com:443"); ok {
		t.Fatal("ask stored a rule after the plugin was removed")
	}
}

func TestVaultsAreSeparate(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if err := h.s.ApplyInstall("prod", sampleManifest(t, "github-cli.cvplugin.yaml"), nil); err != nil {
		t.Fatal(err)
	}
	if err := h.s.ApplyInstall("research", sampleManifest(t, "linode.cvplugin.yaml"), nil); err != nil {
		t.Fatal(err)
	}
	prod := hostsOf(h.list(t, "prod"))
	research := hostsOf(h.list(t, "research"))
	if reflect.DeepEqual(prod, research) {
		t.Fatalf("vaults share rules: %v", prod)
	}
	if _, ok := findOptional(h.list(t, "research"), "github.com:443"); ok {
		t.Fatal("prod rule leaked into research")
	}
}

func TestSpecificity(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	wide := mustManifest(t, `manifest: 1
id: wide
name: Wide
version: "0.1.0"
protocol: cv.plugin.v1
author: Test
repository: github.com/acme/plugins
daemons:
  w: {}
networkRules:
  static:
    - "*.example.com:443"
  dynamic: true
assets:
  plugin.wasm: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  w-linux-arm64: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
`)
	narrow := mustManifest(t, `manifest: 1
id: narrow
name: Narrow
version: "0.1.0"
protocol: cv.plugin.v1
author: Test
repository: github.com/acme/plugins
daemons:
  n: {}
networkRules:
  static:
    - "a.example.com:443"
assets:
  plugin.wasm: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  n-linux-arm64: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
`)
	if err := h.s.ApplyInstall("prod", wide, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.s.ApplyInstall("prod", narrow, nil); err != nil {
		t.Fatal(err)
	}
	d, err := h.s.Allowed("prod", "narrow", "n", "a.example.com", 443)
	if err != nil || !d.Allow || d.Rule.Host != "a.example.com:443" {
		t.Fatalf("exact = %+v %v", d, err)
	}
	// Vault-wide: the most specific rule wins whichever plugin defined it.
	d, err = h.s.Allowed("prod", "wide", "w", "a.example.com", 443)
	if err != nil || !d.Allow || d.Rule.Host != "a.example.com:443" {
		t.Fatalf("wide on exact name = %+v %v", d, err)
	}
	d, err = h.s.Allowed("prod", "wide", "w", "b.example.com", 443)
	if err != nil || !d.Allow || d.Rule.Host != "*.example.com:443" {
		t.Fatalf("wildcard = %+v %v", d, err)
	}
	if err := h.s.Block("prod", "a.example.com:443"); err != nil {
		t.Fatal(err)
	}
	d, err = h.s.Allowed("prod", "narrow", "n", "a.example.com", 443)
	if err != nil || d.Allow || d.Reason != "blocked by a.example.com:443" {
		t.Fatalf("exact block = %+v %v", d, err)
	}
	d, err = h.s.Allowed("prod", "wide", "w", "b.example.com", 443)
	if err != nil || !d.Allow {
		t.Fatalf("other names under the wildcard = %+v %v", d, err)
	}
	if err := h.s.Block("prod", "*.example.com:443"); err != nil {
		t.Fatal(err)
	}
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	_, err = h.s.Ask(context.Background(), "prod", "wide", "w", "c.example.com", "need it")
	if !errors.Is(err, rules.ErrBlocked) {
		t.Fatalf("ask under a blocked wildcard = %v", err)
	}
	if len(h.bio.Requests()) != 0 {
		t.Fatal("blocked wildcard prompted")
	}
}

func TestBadInput(t *testing.T) {
	t.Parallel()
	var store *rules.Store
	if _, err := store.List("prod"); err == nil {
		t.Fatal("nil store List")
	}
	if _, err := rules.Open("", fakebio.New(), func(string) (*audit.Log, error) { return nil, nil }); err == nil {
		t.Fatal("empty directory")
	}
	dir := t.TempDir()
	if _, err := rules.Open(dir, nil, func(string) (*audit.Log, error) { return nil, nil }); err == nil {
		t.Fatal("nil approver")
	}
	if _, err := rules.Open(dir, fakebio.New(), nil); err == nil {
		t.Fatal("nil audit")
	}
	if _, err := rules.Open(dir, fakebio.New(), func(string) (*audit.Log, error) { return nil, nil }, rules.WithClock(nil)); err == nil {
		t.Fatal("nil clock")
	}
	h := newHarness(t)
	if err := h.s.ApplyInstall("prod", nil, nil); err == nil {
		t.Fatal("nil manifest")
	}
	if _, err := h.s.Ask(nil, "prod", "git", "proxy", "github.com", "because"); err == nil {
		t.Fatal("nil context")
	}
}

func TestConcurrent(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if err := h.s.ApplyInstall("prod", sampleManifest(t, "github-cli.cvplugin.yaml"), nil); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var first error
	fail := func(err error) {
		if err == nil {
			return
		}
		mu.Lock()
		if first == nil {
			first = err
		}
		mu.Unlock()
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := h.s.List("prod"); err != nil {
				fail(err)
			}
			if _, err := h.s.Allowed("prod", "github-cli", "cli", "github.com", 443); err != nil {
				fail(err)
			}
			if err := h.s.Block("prod", "github.com:443"); err != nil {
				fail(err)
			}
		}()
	}
	wg.Wait()
	if first != nil {
		t.Fatal(first)
	}
	got := findRule(t, h.list(t, "prod"), "github.com:443")
	if !got.Blocked {
		t.Fatal("concurrent block did not stick")
	}
}

type harness struct {
	s         *rules.Store
	log       *audit.Log
	bio       *fakebio.Approver
	clk       *clock
	rulesDir  string
	failAudit atomic.Bool
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

func newHarness(t *testing.T, opts ...rules.Option) *harness {
	t.Helper()
	dir := t.TempDir()
	h := &harness{
		bio:      fakebio.New(),
		clk:      &clock{t: time.Date(2026, 12, 19, 0, 51, 0, 0, time.UTC)},
		rulesDir: filepath.Join(dir, "rules"),
	}
	lg, err := audit.Open(filepath.Join(dir, "audit"), audit.WithClock(h.clk.now))
	if err != nil {
		t.Fatal(err)
	}
	h.log = lg
	s, err := rules.Open(h.rulesDir, h.bio, func(string) (*audit.Log, error) {
		if h.failAudit.Load() {
			return nil, errors.New("audit disk full")
		}
		return h.log, nil
	}, append([]rules.Option{rules.WithClock(h.clk.now)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	h.s = s
	return h
}

func (h *harness) installSamples(t *testing.T) {
	t.Helper()
	if err := h.s.ApplyInstall("prod", sampleManifest(t, "github-cli.cvplugin.yaml"), nil); err != nil {
		t.Fatal(err)
	}
	h.installGit(t)
	if err := h.s.ApplyInstall("prod", sampleManifest(t, "kubernetes.cvplugin.yaml"), nil); err != nil {
		t.Fatal(err)
	}
	if err := h.s.ApplyInstall("prod", sampleManifest(t, "shell.cvplugin.yaml"), nil); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) installGit(t *testing.T) {
	t.Helper()
	err := h.s.ApplyInstall("prod", sampleManifest(t, "git.cvplugin.yaml"), map[string][]string{
		"hosts": {"github.com", "gitlab.example.com", "*.visualstudio.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (h *harness) list(t *testing.T, vault string) []rules.Rule {
	t.Helper()
	got, err := h.s.List(vault)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func sampleManifest(t *testing.T, name string) *manifest.Manifest {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "rewrite", "samples", "manifests", name))
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse(b)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return m
}

func numericManifest(hostport string) string {
	return fmt.Sprintf(`manifest: 1
id: num
name: Num
version: "0.1.0"
protocol: cv.plugin.v1
author: Test
repository: github.com/acme/plugins
daemons:
  d: {}
networkRules:
  static:
    - %q
assets:
  plugin.wasm: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  d-linux-arm64: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
`, hostport)
}

func mustManifest(t *testing.T, text string) *manifest.Manifest {
	t.Helper()
	m, err := manifest.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func findRule(t *testing.T, list []rules.Rule, host string) rules.Rule {
	t.Helper()
	r, ok := findOptional(list, host)
	if !ok {
		t.Fatalf("no rule %s in %v", host, hostsOf(list))
	}
	return r
}

func findOptional(list []rules.Rule, host string) (rules.Rule, bool) {
	for _, r := range list {
		if r.Host == host {
			return r, true
		}
	}
	return rules.Rule{}, false
}

func hostsOf(list []rules.Rule) []string {
	out := make([]string, len(list))
	for i, r := range list {
		out[i] = r.Host
	}
	return out
}

func sameRules(a, b []rules.Rule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Host != b[i].Host || a[i].Vault != b[i].Vault || a[i].Kind != b[i].Kind || a[i].Blocked != b[i].Blocked || a[i].How != b[i].How {
			return false
		}
		if !a[i].AddedAt.Equal(b[i].AddedAt) {
			return false
		}
		if !reflect.DeepEqual(a[i].Plugins, b[i].Plugins) {
			return false
		}
	}
	return true
}

func countKind(t *testing.T, lg *audit.Log, kind string) int {
	t.Helper()
	rows, err := lg.Query(audit.Filter{Kind: kind}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return len(rows)
}

func stringsContains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && (s == sub || len(sub) > 0 && contains(s, sub)))
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// Rules are defined by plugins and applied vault-wide. An asked rule kept
// after its plugin is removed allows nobody until that plugin returns.
func TestVaultWideRules(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installSamples(t)
	ctx := context.Background()
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.Ask(ctx, "prod", "kubernetes", "kubed", "aks.example.com", "Allow cluster aks"); err != nil {
		t.Fatal(err)
	}
	d, err := h.s.Allowed("prod", "git", "proxy", "aks.example.com", 443)
	if err != nil || !d.Allow {
		t.Fatalf("another plugin's daemon on an asked host = %+v %v", d, err)
	}
	d, err = h.s.Allowed("prod", "kubernetes", "kubed", "api.github.com", 443)
	if err != nil || !d.Allow {
		t.Fatalf("kubed on github-cli's fixed host = %+v %v", d, err)
	}
	if err := h.s.Block("prod", "api.github.com:443"); err != nil {
		t.Fatal(err)
	}
	d, err = h.s.Allowed("prod", "kubernetes", "kubed", "api.github.com", 443)
	if err != nil || d.Allow {
		t.Fatalf("a block applies to every plugin = %+v %v", d, err)
	}
	if err := h.s.RemovePlugin("prod", "kubernetes"); err != nil {
		t.Fatal(err)
	}
	d, err = h.s.Allowed("prod", "git", "proxy", "aks.example.com", 443)
	if err != nil || d.Allow {
		t.Fatalf("asked rule of a removed plugin still allows = %+v %v", d, err)
	}
}

// A vault shell's traffic follows the vault's rules without being a plugin.
func TestShellIdentity(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installSamples(t)
	d, err := h.s.Allowed("prod", rules.ShellPlugin, "shell", "api.github.com", 443)
	if err != nil || !d.Allow {
		t.Fatalf("shell on an allowed host = %+v %v", d, err)
	}
	d, err = h.s.Allowed("prod", rules.ShellPlugin, "shell", "example.org", 443)
	if err != nil || d.Allow {
		t.Fatalf("shell on a host with no rule = %+v %v", d, err)
	}
	if err := h.s.Block("prod", "api.github.com:443"); err != nil {
		t.Fatal(err)
	}
	d, err = h.s.Allowed("prod", rules.ShellPlugin, "shell", "api.github.com", 443)
	if err != nil || d.Allow {
		t.Fatalf("shell on a blocked host = %+v %v", d, err)
	}
}

// Refresh re-applies a plugin's fixed hosts from a newer manifest: a host
// the manifest dropped goes, approved hosts and blocks stay, and a refresh
// that changes nothing writes nothing.
func TestRefreshReappliesFixedHosts(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installSamples(t)
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.Ask(context.Background(), "prod", "kubernetes", "kubed", "aks.example.com", "Allow cluster aks"); err != nil {
		t.Fatal(err)
	}
	if err := h.s.Block("prod", "api.github.com:443"); err != nil {
		t.Fatal(err)
	}
	m := sampleManifest(t, "github-cli.cvplugin.yaml")
	m.NetworkRules.Static = []string{"github.com:443"}
	if err := h.s.Refresh("prod", m); err != nil {
		t.Fatal(err)
	}
	list := h.list(t, "prod")
	if r, ok := findOptional(list, "api.github.com:443"); ok && !r.Blocked {
		t.Fatalf("dropped host still allowed: %+v", r)
	}
	if _, ok := findOptional(list, "github.com:443"); !ok {
		t.Fatal("kept host removed")
	}
	if asked := findRule(t, list, "aks.example.com:443"); asked.Kind != rules.Asked {
		t.Fatalf("approved host lost: %+v", asked)
	}
	before, _ := os.ReadFile(filepath.Join(h.rulesDir, "prod.json"))
	if err := h.s.Refresh("prod", m); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(h.rulesDir, "prod.json"))
	if string(before) != string(after) {
		t.Fatal("a refresh that changes nothing wrote the rules file")
	}
	if err := h.s.Refresh("prod", sampleManifest(t, "linode.cvplugin.yaml")); err == nil {
		t.Fatal("refresh of a plugin that is not installed succeeded")
	}
}

// Git dropped its hosts list in favour of the plugins that sign in to git
// hosts: the start-up refresh of an installed Git with recorded hosts must
// drop those values and the hosts they expanded to, not fail.
func TestRefreshDropsUndeclaredVariables(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installGit(t)
	m := sampleManifest(t, "git.cvplugin.yaml")
	m.Variables = nil
	m.NetworkRules.Static = nil
	m.NetworkRules.Dynamic = true
	if err := h.s.Refresh("prod", m); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	for _, host := range []string{"github.com:443", "gitlab.example.com:443"} {
		if r, ok := findOptional(h.list(t, "prod"), host); ok && !r.Blocked {
			t.Fatalf("%s still allowed from the dropped variable: %+v", host, r)
		}
	}
	// The saved state still loads (no value for an undeclared variable).
	if err := h.s.Refresh("prod", m); err != nil {
		t.Fatalf("second refresh: %v", err)
	}
}

// A plugin installed before its manifest gained an integration (same
// version, dev build refreshed its files): the start-up refresh saves the
// new manifest though its hosts did not change, so a cluster Azure CLI
// lists can be added.
func TestRefreshSavesNewIntegrations(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	old := pluginManifest(t, "azure-cli")
	old.Integrations = nil
	if err := h.s.ApplyInstall("prod", old, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.s.ApplyInstall("prod", pluginManifest(t, "kubernetes"), nil); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	via := map[string]string{"aks-a.example.com:443": "azure-cli"}
	if _, err := h.s.AskMany(ctx, "prod", "kubernetes", "kubed", []string{"aks-a.example.com:443"}, "Add cluster aks-a", via); err == nil || !strings.Contains(err.Error(), "provides no integration") {
		t.Fatalf("old manifest: %v", err)
	}
	if err := h.s.Refresh("prod", pluginManifest(t, "azure-cli")); err != nil {
		t.Fatal(err)
	}
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.AskMany(ctx, "prod", "kubernetes", "kubed", []string{"aks-a.example.com:443"}, "Add cluster aks-a", via); err != nil {
		t.Fatalf("after refresh: %v", err)
	}
	before, _ := os.ReadFile(filepath.Join(h.rulesDir, "prod.json"))
	if err := h.s.Refresh("prod", pluginManifest(t, "azure-cli")); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(h.rulesDir, "prod.json"))
	if string(before) != string(after) {
		t.Fatal("a refresh with the same manifest wrote the rules file")
	}
}

func pluginManifest(t *testing.T, id string) *manifest.Manifest {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "plugins", id, "cvplugin.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse(b)
	if err != nil {
		t.Fatalf("parse %s: %v", id, err)
	}
	return m
}

// A host Kubernetes adds for a cluster Azure CLI listed records azure-cli
// as its via, says so in the Touch ID prompt, and only a plugin that
// provides an integration to Kubernetes can be named.
func TestAskManyVia(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	for _, id := range []string{"kubernetes", "azure-cli", "github-cli"} {
		if err := h.s.ApplyInstall("prod", pluginManifest(t, id), nil); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()

	// github-cli provides to Git, not Kubernetes: refused before any prompt.
	if _, err := h.s.AskMany(ctx, "prod", "kubernetes", "kubed", []string{"aks-a.example.com:443"}, "Add cluster aks-a", map[string]string{"aks-a.example.com:443": "github-cli"}); err == nil || !strings.Contains(err.Error(), "provides no integration") {
		t.Fatalf("github-cli via = %v", err)
	}
	if _, err := h.s.AskMany(ctx, "prod", "kubernetes", "kubed", []string{"aks-a.example.com:443"}, "Add cluster aks-a", map[string]string{"aks-a.example.com:443": "linode"}); err == nil {
		t.Fatal("an uninstalled via was accepted")
	}

	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	added, err := h.s.AskMany(ctx, "prod", "kubernetes", "kubed",
		[]string{"aks-a.example.com:443", "plain.example.com:443"}, "Add 2 clusters",
		map[string]string{"aks-a.example.com:443": "azure-cli"})
	if err != nil || len(added) != 2 {
		t.Fatalf("ask = %v %v", added, err)
	}
	reqs := h.bio.Requests()
	if got := reqs[len(reqs)-1].Reason; !strings.Contains(got, "(listed by “Azure CLI” (azure-cli))") {
		t.Fatalf("prompt %q does not name the listing plugin", got)
	}
	list := h.list(t, "prod")
	if r := findRule(t, list, "aks-a.example.com:443"); strings.Join(r.Via, ",") != "azure-cli" {
		t.Fatalf("via = %v", r.Via)
	}
	if r := findRule(t, list, "plain.example.com:443"); len(r.Via) != 0 {
		t.Fatalf("plain host via = %v", r.Via)
	}
}

// Kubernetes drops a removed cluster's address: only its own asked claim
// goes, with no prompt; other hosts, other plugins' hosts and blocks stay.
func TestDropAsked(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.installSamples(t)
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := h.s.AskMany(ctx, "prod", "kubernetes", "kubed", []string{"aks-a.example.com:443", "aks-b.example.com:443", "blocked.example.com:443"}, "Add clusters", nil); err != nil {
		t.Fatal(err)
	}
	if err := h.s.Block("prod", "blocked.example.com:443"); err != nil {
		t.Fatal(err)
	}
	dropped, err := h.s.DropAsked("prod", "kubernetes", []string{"aks-a.example.com", "api.github.com:443", "blocked.example.com:443"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(dropped, ",") != "aks-a.example.com:443,blocked.example.com:443" {
		t.Fatalf("dropped %v", dropped)
	}
	list := h.list(t, "prod")
	if _, ok := findOptional(list, "aks-a.example.com:443"); ok {
		t.Fatal("dropped host still listed")
	}
	if dec, _ := h.s.Allowed("prod", "kubernetes", "kubed", "aks-a.example.com", 443); dec.Allow {
		t.Fatal("dropped host still allowed")
	}
	findRule(t, list, "aks-b.example.com:443")
	findRule(t, list, "api.github.com:443")
	if r := findRule(t, list, "blocked.example.com:443"); !r.Blocked {
		t.Fatalf("block lost: %+v", r)
	}
	before, _ := os.ReadFile(filepath.Join(h.rulesDir, "prod.json"))
	if got, err := h.s.DropAsked("prod", "kubernetes", []string{"aks-a.example.com:443"}); err != nil || len(got) != 0 {
		t.Fatalf("second drop %v %v", got, err)
	}
	after, _ := os.ReadFile(filepath.Join(h.rulesDir, "prod.json"))
	if string(before) != string(after) {
		t.Fatal("a drop of nothing wrote the rules file")
	}
	if _, err := h.s.DropAsked("prod", "linode", []string{"aks-b.example.com:443"}); err == nil {
		t.Fatal("drop for a plugin that is not installed succeeded")
	}
}

// The How column names the unlock method that approved an asked host, from
// the installation (WithApproverName); "Approved" when none is named.
func TestAskHowNamesTheApprovingMethod(t *testing.T) {
	ctx := context.Background()
	name := "Mac password"
	h := newHarness(t, rules.WithApproverName(func() string { return name }))
	h.installSamples(t)
	if err := h.bio.Script(biometric.Approved, biometric.Approved); err != nil {
		t.Fatal(err)
	}
	got, err := h.s.Ask(ctx, "prod", "kubernetes", "kubed", "aks.example.com", "Allow cluster aks")
	if err != nil {
		t.Fatal(err)
	}
	if got.How != "Mac password, 19 Dec 2026 00:51 UTC" {
		t.Fatalf("how = %q", got.How)
	}
	name = ""
	got, err = h.s.Ask(ctx, "prod", "kubernetes", "kubed", "eks.example.com", "Allow cluster eks")
	if err != nil {
		t.Fatal(err)
	}
	if got.How != "Approved, 19 Dec 2026 00:51 UTC" {
		t.Fatalf("how with no single method = %q", got.How)
	}
}
