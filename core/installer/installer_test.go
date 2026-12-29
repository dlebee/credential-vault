//go:build fakes

package installer_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/device"
	fakebio "github.com/dlebee/credential-vault/core/fakes/biometric"
	fakereleases "github.com/dlebee/credential-vault/core/fakes/releases"
	faketools "github.com/dlebee/credential-vault/core/fakes/toolsrc"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	portreleases "github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/core/rules"
)

const helloRepo = "github.com/acme/cv-hello"

func TestInstall(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		folder    bool
		developer bool
	}{
		{name: "github", folder: false, developer: false},
		{name: "local folder", folder: true, developer: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, false)
			files := helloFiles(t, "0.1.0", "")
			src := h.publish(t, files, tt.folder)
			plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
			if err != nil {
				t.Fatal(err)
			}
			if plan.Developer != tt.developer {
				t.Fatalf("developer = %v, want %v", plan.Developer, tt.developer)
			}
			if plan.ID != "hello" || plan.Name != "Hello" || plan.Version != "0.1.0" || plan.Author != "Acme" {
				t.Fatalf("identity = %+v", plan)
			}
			if plan.Repository != helloRepo || plan.Tag != "v0.1.0" || plan.Path != "" {
				t.Fatalf("source = %+v", plan)
			}
			if len(plan.Daemons) != 1 || plan.Daemons[0].Name != "hellod" {
				t.Fatalf("daemons = %+v", plan.Daemons)
			}
			if len(plan.Daemons[0].Channels) != 1 || plan.Daemons[0].Channels[0].Name != "api" || !plan.Daemons[0].Channels[0].TLS {
				t.Fatalf("channels = %+v", plan.Daemons[0].Channels)
			}
			if plan.Dynamic || len(plan.Hosts) != 0 || len(plan.Tools) != 0 || len(plan.Optional) != 0 || len(plan.Exports) != 0 || len(plan.Variables) != 0 {
				t.Fatalf("plan = %+v", plan)
			}
			if len(h.bio.Requests()) != 0 {
				t.Fatal("plan prompted")
			}
			if err := h.bio.Script(biometric.Approved); err != nil {
				t.Fatal(err)
			}
			reason := "Add Hello 0.1.0 to vault prod."
			if err := h.ins.Apply(context.Background(), plan, installer.Choices{}, reason); err != nil {
				t.Fatal(err)
			}
			shown := h.bio.Requests()
			if len(shown) != 1 || shown[0].Reason != reason || shown[0].Vault != "prod" {
				t.Fatalf("prompt = %+v", shown)
			}
			dir := filepath.Join(h.root, "plugins", "prod", "hello", "0.1.0")
			for _, name := range []string{"cvplugin.yaml", "plugin.wasm", "hellod-linux-arm64", "SHA256SUMS", installer.LockName} {
				info, err := os.Stat(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
					t.Fatalf("%s mode %o", name, info.Mode().Perm())
				}
			}
			got, err := os.ReadFile(filepath.Join(dir, "cvplugin.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(files["cvplugin.yaml"]) {
				t.Fatal("installed manifest differs")
			}
			if strings.Contains(string(got), portreleases.PlaceholderDigest) {
				t.Fatal("placeholder digest was installed")
			}
			lock, err := resolver.Load(filepath.Join(dir, installer.LockName))
			if err != nil {
				t.Fatal(err)
			}
			if lock.Plugin != "hello" || lock.Version != "0.1.0" || lock.Arch != "arm64" || len(lock.Tools) != 0 {
				t.Fatalf("lock = %+v", lock)
			}
			recs, err := h.ins.Installed("prod")
			if err != nil {
				t.Fatal(err)
			}
			if len(recs) != 1 || recs[0].ID != "hello" || recs[0].Version != "0.1.0" || recs[0].Developer != tt.developer {
				t.Fatalf("installed = %+v", recs)
			}
			rows, err := h.log.Query(audit.Filter{Kind: installer.EventInstall}, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 || rows[0].Plugin != "hello" || rows[0].Fields["version"] != "0.1.0" {
				t.Fatalf("audit = %+v", rows)
			}
			if err := h.log.Verify(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPlanShows(t *testing.T) {
	t.Parallel()
	h := newHarness(t, false)
	kube, err := faketools.NewKubernetes([]faketools.KubeBinary{{
		Version: "1.39.8", Arch: "arm64", Body: []byte("kubectl"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kube.Close)
	h.reopen(t, &toolsrc.Resolver{KubeBase: kube.URL, Client: kube.Client()}, false)

	wasm := []byte("wasm")
	daemon := []byte("daemon")
	pin := strings.Repeat("ab", 32)
	yaml := fmt.Sprintf(`manifest: 1
id: demo
name: Demo
version: "0.1.0"
protocol: cv.plugin.v1
author: Acme
repository: github.com/acme/cv-demo
tools:
  kubectl: ">=1.36 <1.40"
  kubelogin:
    version: ">=0.2.22 <0.3"
    optional: true
    description: Lets kubectl sign in
    suggest: kubernetes
  helper:
    version: "1.2.3"
    url: "https://example.com/helper-1.2.3"
    sha256: "%s"
    optional: true
    description: An extra tool
variables:
  hosts:
    description: Hosts this vault serves
    type: host
    list: true
    choices:
      - github.com
      - gitlab.com
    custom: true
daemons:
  demo:
    channels:
      api:
        type: tcp
        tls: true
exports:
  - "{{vault}}.config"
networkRules:
  static:
    - "{{hosts}}:443"
assets:
  plugin.wasm: "sha256:%s"
  demo-linux-arm64: "sha256:%s"
`, pin, sumHex(wasm), sumHex(daemon))
	files := map[string][]byte{
		"cvplugin.yaml":    []byte(yaml),
		"plugin.wasm":      wasm,
		"demo-linux-arm64": daemon,
	}
	src := h.publishRepo(t, "acme", "cv-demo", "v0.1.0", files)
	vars := map[string][]string{"hosts": {"github.com", "gitlab.com"}}
	plan, err := h.ins.Plan(context.Background(), src, "prod", vars)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Tools) != 1 || plan.Tools[0].Name != "kubectl" || plan.Tools[0].Version != "1.39.8" || plan.Tools[0].Source != "dl.k8s.io" {
		t.Fatalf("tools = %+v", plan.Tools)
	}
	if len(plan.Optional) != 2 || plan.Optional[0].Name != "helper" || plan.Optional[1].Name != "kubelogin" {
		t.Fatalf("optional = %+v", plan.Optional)
	}
	if plan.Optional[1].Suggest != "kubernetes" || plan.Optional[1].Description != "Lets kubectl sign in" {
		t.Fatalf("kubelogin = %+v", plan.Optional[1])
	}
	if !reflect.DeepEqual(plan.Hosts, []string{"github.com:443", "gitlab.com:443"}) {
		t.Fatalf("hosts = %v", plan.Hosts)
	}
	if !reflect.DeepEqual(plan.Exports, []string{"prod.config"}) {
		t.Fatalf("exports = %v", plan.Exports)
	}
	if len(plan.Variables) != 1 || plan.Variables[0].Name != "hosts" || !plan.Variables[0].List || !plan.Variables[0].Custom {
		t.Fatalf("variables = %+v", plan.Variables)
	}
	if !reflect.DeepEqual(plan.Variables[0].Choices, []string{"github.com", "gitlab.com"}) {
		t.Fatalf("choices = %v", plan.Variables[0].Choices)
	}
	if !reflect.DeepEqual(plan.Variables[0].Values, []string{"github.com", "gitlab.com"}) {
		t.Fatalf("values = %v", plan.Variables[0].Values)
	}
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := h.ins.Apply(context.Background(), plan, installer.Choices{
		Optional:  map[string]bool{"helper": true},
		Variables: vars,
	}, "Add Demo 0.1.0 to vault prod."); err != nil {
		t.Fatal(err)
	}
	lock, err := resolver.Load(filepath.Join(h.root, "plugins", "prod", "demo", "0.1.0", installer.LockName))
	if err != nil {
		t.Fatal(err)
	}
	if len(lock.Tools) != 2 || lock.Tools[0].Name != "helper" || lock.Tools[1].Name != "kubectl" {
		t.Fatalf("lock = %+v", lock.Tools)
	}
	list, err := h.rules.List("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("rules = %+v", list)
	}
}

func TestAddOptional(t *testing.T) {
	t.Parallel()
	h := newHarness(t, false)
	kube, err := faketools.NewKubernetes([]faketools.KubeBinary{{
		Version: "1.39.8", Arch: "arm64", Body: []byte("kubectl"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kube.Close)
	h.reopen(t, &toolsrc.Resolver{KubeBase: kube.URL, Client: kube.Client()}, false)

	wasm := []byte("wasm")
	daemon := []byte("daemon")
	pin := strings.Repeat("ab", 32)
	yaml := fmt.Sprintf(`manifest: 1
id: demo
name: Demo
version: "0.1.0"
protocol: cv.plugin.v1
author: Acme
repository: github.com/acme/cv-demo
tools:
  kubectl: ">=1.36 <1.40"
  helper:
    version: "1.2.3"
    url: "https://example.com/helper-1.2.3"
    sha256: "%s"
    optional: true
    description: An extra tool
daemons:
  demo:
    channels:
      api:
        type: tcp
        tls: true
assets:
  plugin.wasm: "sha256:%s"
  demo-linux-arm64: "sha256:%s"
`, pin, sumHex(wasm), sumHex(daemon))
	files := map[string][]byte{
		"cvplugin.yaml":    []byte(yaml),
		"plugin.wasm":      wasm,
		"demo-linux-arm64": daemon,
	}
	src := h.publishRepo(t, "acme", "cv-demo", "v0.1.0", files)
	plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := h.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Demo 0.1.0 to vault prod."); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ins.AddOptional(context.Background(), "prod", "demo", "kubectl"); err == nil {
		t.Fatal("required tool added as optional")
	}
	locked, err := h.ins.LockOptional(context.Background(), "prod", "demo", "helper")
	if err != nil {
		t.Fatal(err)
	}
	if locked.Name != "helper" || locked.Version != "1.2.3" {
		t.Fatalf("lock optional %+v", locked)
	}
	before, err := resolver.Load(filepath.Join(h.root, "plugins", "prod", "demo", "0.1.0", installer.LockName))
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Tools) != 1 {
		t.Fatalf("LockOptional wrote the lock: %+v", before.Tools)
	}
	got, err := h.ins.AddOptional(context.Background(), "prod", "demo", "helper")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "helper" || got.Version != "1.2.3" {
		t.Fatalf("locked %+v", got)
	}
	lock, err := resolver.Load(filepath.Join(h.root, "plugins", "prod", "demo", "0.1.0", installer.LockName))
	if err != nil {
		t.Fatal(err)
	}
	if len(lock.Tools) != 2 {
		t.Fatalf("lock = %+v", lock.Tools)
	}
	recs, err := h.ins.Installed("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || len(recs[0].Optional) != 1 || recs[0].Optional[0] != "helper" {
		t.Fatalf("installed %+v", recs)
	}

	// Removing it takes it out of the lock and the record; again is a no-op.
	if err := h.ins.RemoveOptional(context.Background(), "prod", "demo", "kubectl"); err == nil {
		t.Fatal("required tool removed as optional")
	}
	for i := 0; i < 2; i++ {
		if err := h.ins.RemoveOptional(context.Background(), "prod", "demo", "helper"); err != nil {
			t.Fatal(err)
		}
	}
	lock, err = resolver.Load(filepath.Join(h.root, "plugins", "prod", "demo", "0.1.0", installer.LockName))
	if err != nil {
		t.Fatal(err)
	}
	if len(lock.Tools) != 1 || lock.Tools[0].Name == "helper" {
		t.Fatalf("lock after remove = %+v", lock.Tools)
	}
	recs, err = h.ins.Installed("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || len(recs[0].Optional) != 0 {
		t.Fatalf("installed after remove %+v", recs)
	}
}

func TestPlanRefuses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		want error
		src  func(t *testing.T, h *harness) installer.Source
	}{
		{
			name: "tampered asset",
			want: portreleases.ErrChecksum,
			src: func(t *testing.T, h *harness) installer.Source {
				files := helloFiles(t, "0.1.0", "")
				return h.publishTampered(t, files)
			},
		},
		{
			name: "wrong repository",
			want: installer.ErrRepository,
			src: func(t *testing.T, h *harness) installer.Source {
				files := helloFiles(t, "0.1.0", "")
				files["cvplugin.yaml"] = []byte(strings.Replace(string(files["cvplugin.yaml"]), helloRepo, "github.com/acme/cv-other", 1))
				return h.publish(t, files, false)
			},
		},
		{
			name: "placeholder digest",
			want: portreleases.ErrPlaceholder,
			src: func(t *testing.T, h *harness) installer.Source {
				raw, err := os.ReadFile(samplePath())
				if err != nil {
					t.Fatal(err)
				}
				files := map[string][]byte{
					"cvplugin.yaml":      raw,
					"plugin.wasm":        readTestdata(t, "plugin.wasm"),
					"hellod-linux-arm64": readTestdata(t, "hellod-linux-arm64"),
				}
				return h.publish(t, files, false)
			},
		},
		{
			name: "manifest digest",
			want: installer.ErrDigest,
			src: func(t *testing.T, h *harness) installer.Source {
				files := helloFiles(t, "0.1.0", "")
				bad := "sha256:" + strings.Repeat("0", 64)
				files["cvplugin.yaml"] = []byte(strings.Replace(string(files["cvplugin.yaml"]), "sha256:"+sumHex(files["plugin.wasm"]), bad, 1))
				return h.publish(t, files, false)
			},
		},
		{
			name: "mutable release",
			want: installer.ErrMutable,
			src: func(t *testing.T, h *harness) installer.Source {
				files := helloFiles(t, "0.1.0", "")
				return h.publishMutable(t, files)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, false)
			src := tt.src(t, h)
			_, err := h.ins.Plan(context.Background(), src, "prod", nil)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
			if len(h.bio.Requests()) != 0 {
				t.Fatal("refusal prompted")
			}
			recs, err := h.ins.Installed("prod")
			if err != nil {
				t.Fatal(err)
			}
			if len(recs) != 0 {
				t.Fatalf("installed = %+v", recs)
			}
		})
	}
}

func TestUpdate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		quiet     bool
		v1extra   string
		v2extra   string
		wantAsk   bool
		wantHosts []string
		wantDyn   bool
		wantTools []string
	}{
		{
			name:      "new host prompts even when quiet",
			quiet:     true,
			v1extra:   "networkRules:\n  static:\n    - github.com:443\n",
			v2extra:   "networkRules:\n  static:\n    - github.com:443\n    - api.github.com:443\n",
			wantAsk:   true,
			wantHosts: []string{"api.github.com:443"},
		},
		{
			name:    "version only applies when quiet",
			quiet:   true,
			v1extra: "networkRules:\n  static:\n    - github.com:443\n",
			v2extra: "networkRules:\n  static:\n    - github.com:443\n",
			wantAsk: false,
		},
		{
			name:    "version only prompts when quiet is off",
			quiet:   false,
			v1extra: "networkRules:\n  static:\n    - github.com:443\n",
			v2extra: "networkRules:\n  static:\n    - github.com:443\n",
			wantAsk: true,
		},
		{
			name:    "dynamic turned on prompts",
			quiet:   true,
			v1extra: "networkRules:\n  static:\n    - github.com:443\n  dynamic: false\n",
			v2extra: "networkRules:\n  static:\n    - github.com:443\n  dynamic: true\n",
			wantAsk: true,
			wantDyn: true,
		},
		{
			name:      "new tool prompts",
			quiet:     true,
			v2extra:   "tools:\n  helper:\n    version: \"1.0.0\"\n    url: \"https://example.com/helper-1.0.0\"\n    sha256: \"" + strings.Repeat("cd", 32) + "\"\n",
			wantAsk:   true,
			wantTools: []string{"helper"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, tt.quiet)
			v1 := helloFiles(t, "0.1.0", tt.v1extra)
			v2 := helloFiles(t, "0.2.0", tt.v2extra)
			h.publishVersions(t, map[string]map[string][]byte{"v0.1.0": v1, "v0.2.0": v2})
			src := installer.Source{
				Repo:   portreleases.Repo{Owner: "acme", Name: "cv-hello"},
				Client: h.rel,
				Tag:    "v0.1.0",
			}
			plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := h.bio.Script(biometric.Approved); err != nil {
				t.Fatal(err)
			}
			if err := h.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Hello 0.1.0 to vault prod."); err != nil {
				t.Fatal(err)
			}
			before := len(h.bio.Requests())
			if newest, err := h.ins.Newest(context.Background(), "prod", "hello"); err != nil || newest != "0.2.0" {
				t.Fatalf("newest = %q, %v", newest, err)
			}
			up, err := h.ins.Update(context.Background(), "prod", "hello")
			if err != nil {
				t.Fatal(err)
			}
			if up.Plan.Version != "0.2.0" || up.Plan.Replaces != "0.1.0" {
				t.Fatalf("plan = %+v", up.Plan)
			}
			if !reflect.DeepEqual(up.Diff.NewHosts, nonNil(tt.wantHosts)) {
				t.Fatalf("new hosts = %v, want %v", up.Diff.NewHosts, tt.wantHosts)
			}
			if up.Diff.DynamicOn != tt.wantDyn {
				t.Fatalf("dynamic = %v", up.Diff.DynamicOn)
			}
			if got := toolNames(up.Diff.NewTools); !reflect.DeepEqual(got, nonNil(tt.wantTools)) {
				t.Fatalf("new tools = %v, want %v", got, tt.wantTools)
			}
			if up.NeedsApproval != tt.wantAsk || up.Applied == tt.wantAsk {
				t.Fatalf("approval = %v applied = %v", up.NeedsApproval, up.Applied)
			}
			if tt.wantAsk {
				if len(h.bio.Requests()) != before {
					t.Fatal("update prompted before Apply")
				}
				if err := h.bio.Script(biometric.Cancelled); err != nil {
					t.Fatal(err)
				}
				err := h.ins.Apply(context.Background(), up.Plan, installer.Choices{}, "Update Hello to 0.2.0 in vault prod.")
				if !errors.Is(err, installer.ErrNotApproved) {
					t.Fatalf("cancel = %v", err)
				}
				recs, err := h.ins.Installed("prod")
				if err != nil {
					t.Fatal(err)
				}
				if len(recs) != 1 || recs[0].Version != "0.1.0" {
					t.Fatalf("after cancel = %+v", recs)
				}
				if _, err := os.Stat(filepath.Join(h.root, "plugins", "prod", "hello", "0.2.0")); !os.IsNotExist(err) {
					t.Fatalf("0.2.0 exists after cancel: %v", err)
				}
				return
			}
			if len(h.bio.Requests()) != before {
				t.Fatal("quiet update prompted")
			}
			recs, err := h.ins.Installed("prod")
			if err != nil {
				t.Fatal(err)
			}
			if len(recs) != 1 || recs[0].Version != "0.2.0" {
				t.Fatalf("after quiet update = %+v", recs)
			}
			if _, err := os.Stat(filepath.Join(h.root, "plugins", "prod", "hello", "0.1.0")); !os.IsNotExist(err) {
				t.Fatalf("old version remains: %v", err)
			}
			rows, err := h.log.Query(audit.Filter{Kind: installer.EventUpdate}, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 || rows[0].Fields["quiet"] != "true" || rows[0].Fields["to"] != "0.2.0" {
				t.Fatalf("audit = %+v", rows)
			}
		})
	}
}

// Whatever an update adds is in its plan and needs an approval, even when
// quiet updates are on: programs, files, channels, runtimes, calls between
// plugins, a channel made easier to reach, the right to ask for hosts, and
// a tool taken from another place. A pin that moves to a newer version of
// the same file is not another place, and a channel that only gets harder
// to reach is nothing new.
func TestUpdatePlanCarriesEverythingNew(t *testing.T) {
	t.Parallel()
	pin := func(version, url string) string {
		return "tools:\n  helper:\n    version: \"" + version + "\"\n    url: \"" + url + "\"\n    sha256: \"" + strings.Repeat("cd", 32) + "\"\n"
	}
	const helper = "https://example.com/v1.0.0/helper-1.0.0"
	const channel = "      raw:\n        type: unix\n"
	const tcpTLS, socket = "        type: tcp\n        tls: true\n", "        type: unix\n"
	const runtimes = "runtimes:\n  - shell\n  - python\n"
	const calls = "integrations:\n  accepts:\n    - v1/git-credential\n  provides:\n    git:\n      name: cv/git\n      calls:\n        - v1/git-hosts\n        - v1/git-credential\n"
	swap := func(old, new string) func(string) string {
		return func(s string) string { return strings.Replace(s, old, new, 1) }
	}
	for _, tt := range []struct {
		name             string
		v1extra, v2extra string
		v2channel        string
		v1edit, v2edit   func(string) string
		changed          bool
		newTool          bool
		check            func(installer.UpdateDiff) bool
		also             string
	}{
		{name: "nothing", check: func(d installer.UpdateDiff) bool { return !d.Asks() }},
		{name: "a file", v2extra: "exports:\n  - config\n  - \"{{vault}}.conf\"\n",
			check: func(d installer.UpdateDiff) bool {
				return reflect.DeepEqual(d.NewExports, []string{"config", "prod.conf"})
			},
			also: "It also adds 2 files on " + device.This},
		{name: "a channel", v2channel: channel,
			check: func(d installer.UpdateDiff) bool { return reflect.DeepEqual(d.NewChannels, []string{"hellod/raw"}) },
			also:  "It also adds 1 local port or socket"},
		{name: "dynamic", v2extra: "networkRules:\n  dynamic: true\n",
			check: func(d installer.UpdateDiff) bool { return d.DynamicOn },
			also:  "It also may ask for more addresses later"},
		{name: "a pin from another place", v1extra: pin("1.0.0", helper), v2extra: pin("1.0.0", "https://files.example.org/helper-1.0.0"),
			check: func(d installer.UpdateDiff) bool {
				return reflect.DeepEqual(d.NewSources, []installer.ToolSource{{Name: "helper", Source: "pin", URL: "https://files.example.org/helper-1.0.0"}})
			},
			also: "It also gets 1 tool from another source"},
		{name: "a newer pin from the same place", v1extra: pin("1.0.0", helper), v2extra: pin("1.1.0", "https://example.com/v1.1.0/helper-1.1.0"),
			check: func(d installer.UpdateDiff) bool { return !d.Asks() && len(d.ChangedTools) == 1 }},
		{name: "a changed installed copy", v1extra: "exports:\n  - config\n", v2extra: "exports:\n  - config\n", changed: true,
			check: func(d installer.UpdateDiff) bool {
				return reflect.DeepEqual(d.NewDaemons, []string{"hellod"}) && reflect.DeepEqual(d.NewExports, []string{"config"})
			},
			also: "It also adds 1 program in the vault, 1 file on " + device.This + " and 1 local port or socket"},
		{name: "a port that stops using TLS", v2edit: swap("        tls: true\n", ""),
			check: func(d installer.UpdateDiff) bool {
				return reflect.DeepEqual(d.OpenedChannels, []string{"hellod/api"}) && len(d.NewChannels) == 0 &&
					reflect.DeepEqual(d.ChannelKinds, map[string]string{"hellod/api": "TCP port without TLS"})
			},
			also: "It also makes 1 local port or socket easier to reach"},
		{name: "a socket that becomes a port", v1edit: swap(tcpTLS, socket),
			check: func(d installer.UpdateDiff) bool {
				return reflect.DeepEqual(d.OpenedChannels, []string{"hellod/api"}) &&
					reflect.DeepEqual(d.ChannelKinds, map[string]string{"hellod/api": "TCP port with TLS"})
			},
			also: "It also makes 1 local port or socket easier to reach"},
		{name: "a port that becomes a socket", v2edit: swap(tcpTLS, socket),
			check: func(d installer.UpdateDiff) bool { return !d.Asks() }},
		{name: "a port that starts using TLS", v1edit: swap("        tls: true\n", ""),
			check: func(d installer.UpdateDiff) bool { return !d.Asks() }},
		{name: "runtimes", v2extra: runtimes,
			check: func(d installer.UpdateDiff) bool {
				return reflect.DeepEqual(d.NewRuntimes, []string{"python", "shell"})
			},
			also: "It also adds 2 runtimes"},
		{name: "calls between plugins", v2extra: calls,
			check: func(d installer.UpdateDiff) bool {
				return reflect.DeepEqual(d.NewAccepts, []string{"acme/hello/v1/git-credential"}) &&
					reflect.DeepEqual(d.NewProvides, []string{"git: cv/git/v1/git-credential", "git: cv/git/v1/git-hosts"})
			},
			also: "It also adds 3 calls between plugins"},
		{name: "the same runtimes and calls", v1extra: runtimes + calls, v2extra: runtimes + calls,
			check: func(d installer.UpdateDiff) bool { return !d.Asks() }},
		{name: "a new tool and where it comes from", v2extra: pin("1.0.0", helper), newTool: true,
			check: func(d installer.UpdateDiff) bool {
				return len(d.NewTools) == 1 && reflect.DeepEqual(d.NewToolSources, []installer.ToolSource{{Name: "helper", Source: "pin", URL: helper}})
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, true)
			v2 := helloFiles(t, "0.2.0", tt.v2extra)
			v2["cvplugin.yaml"] = []byte(strings.Replace(string(v2["cvplugin.yaml"]), "    channels:\n", "    channels:\n"+tt.v2channel, 1))
			v1 := helloFiles(t, "0.1.0", tt.v1extra)
			for files, edit := range map[*map[string][]byte]func(string) string{&v1: tt.v1edit, &v2: tt.v2edit} {
				if edit == nil {
					continue
				}
				was := string((*files)["cvplugin.yaml"])
				(*files)["cvplugin.yaml"] = []byte(edit(was))
				if string((*files)["cvplugin.yaml"]) == was {
					t.Fatal("the edit changed nothing")
				}
			}
			h.publishVersions(t, map[string]map[string][]byte{"v0.1.0": v1, "v0.2.0": v2})
			src := installer.Source{Repo: portreleases.Repo{Owner: "acme", Name: "cv-hello"}, Client: h.rel, Tag: "v0.1.0"}
			plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := h.bio.Script(biometric.Approved); err != nil {
				t.Fatal(err)
			}
			if err := h.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Hello 0.1.0 to vault prod."); err != nil {
				t.Fatal(err)
			}
			if tt.changed {
				installed := filepath.Join(h.root, "plugins", "prod", "hello", "0.1.0", "cvplugin.yaml")
				if err := os.WriteFile(installed, helloFiles(t, "0.1.0", tt.v1extra+"# changed\n")["cvplugin.yaml"], 0o600); err != nil {
					t.Fatal(err)
				}
			}
			up, err := h.ins.Update(context.Background(), "prod", "hello")
			if err != nil {
				t.Fatal(err)
			}
			if !tt.check(up.Diff) || !reflect.DeepEqual(up.Plan.Diff, up.Diff) {
				t.Fatalf("diff = %+v, in the plan %+v", up.Diff, up.Plan.Diff)
			}
			if got := up.Plan.Diff.Also(); got != tt.also {
				t.Fatalf("also = %q, want %q", got, tt.also)
			}
			if asks := tt.also != "" || tt.newTool; up.NeedsApproval != asks || up.Applied == asks {
				t.Fatalf("approval = %v, applied = %v", up.NeedsApproval, up.Applied)
			}
		})
	}
}

// Everything that is new fits one sentence, each kind by its count.
func TestUpdateDiffCountsInOneSentence(t *testing.T) {
	d := installer.UpdateDiff{NewDaemons: []string{"a"}, NewExports: []string{"b", "c"}, NewChannels: []string{"d/e", "d/f"},
		NewSources: []installer.ToolSource{{Name: "g"}, {Name: "h"}}, DynamicOn: true}
	want := "It also adds 1 program in the vault, 2 files on " + device.This + " and 2 local ports or sockets, gets 2 tools from another source and may ask for more addresses later"
	if got := d.Also(); got != want {
		t.Fatalf("also = %q, want %q", got, want)
	}
	d.NewRuntimes, d.NewAccepts, d.NewProvides, d.OpenedChannels = []string{"i"}, []string{"j"}, []string{"k", "l"}, []string{"d/m"}
	want = "It also adds 1 program in the vault, 2 files on " + device.This + ", 2 local ports or sockets, 1 runtime and 3 calls between plugins, makes 1 local port or socket easier to reach, gets 2 tools from another source and may ask for more addresses later"
	if got := d.Also(); got != want {
		t.Fatalf("also = %q, want %q", got, want)
	}
	short := "Also new: 1 program, 2 files, 2 ports or sockets, 1 runtime, 3 calls between plugins, 1 port or socket easier to reach, 2 tools from another source, more addresses later"
	if got := d.AlsoShort(); got != short || len(short) >= len(want) {
		t.Fatalf("in fewer words = %q, want %q", got, short)
	}
	if got := (installer.UpdateDiff{}).AlsoShort(); got != "" {
		t.Fatalf("nothing new, in fewer words = %q", got)
	}
	for name, one := range map[string]installer.UpdateDiff{
		"a runtime":            {NewRuntimes: d.NewRuntimes},
		"an accepted call":     {NewAccepts: d.NewAccepts},
		"a provided call":      {NewProvides: d.NewProvides},
		"a channel opened up":  {OpenedChannels: d.OpenedChannels},
		"a channel of any new": {NewChannels: d.NewChannels},
	} {
		if !one.Asks() {
			t.Fatalf("%s is not something new", name)
		}
	}
	if !(installer.UpdateDiff{NewSources: d.NewSources}).Asks() {
		t.Fatal("a tool from another source is not something new")
	}
}

func TestUpdateApprovesNewHost(t *testing.T) {
	t.Parallel()
	h := newHarness(t, true)
	v1 := helloFiles(t, "0.1.0", "networkRules:\n  static:\n    - github.com:443\n")
	v2 := helloFiles(t, "0.2.0", "networkRules:\n  static:\n    - github.com:443\n    - api.github.com:443\n")
	h.publishVersions(t, map[string]map[string][]byte{"v0.1.0": v1, "v0.2.0": v2})
	src := installer.Source{Repo: portreleases.Repo{Owner: "acme", Name: "cv-hello"}, Client: h.rel, Tag: "v0.1.0"}
	plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.bio.Script(biometric.Approved, biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := h.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Hello 0.1.0 to vault prod."); err != nil {
		t.Fatal(err)
	}
	up, err := h.ins.Update(context.Background(), "prod", "hello")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ins.Apply(context.Background(), up.Plan, installer.Choices{}, "Update Hello to 0.2.0 in vault prod. Add api.github.com:443."); err != nil {
		t.Fatal(err)
	}
	recs, err := h.ins.Installed("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Version != "0.2.0" {
		t.Fatalf("installed = %+v", recs)
	}
	list, err := h.rules.List("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("rules = %+v", list)
	}
}

func TestFolderUpdateSameVersion(t *testing.T) {
	t.Parallel()
	h := newHarness(t, false)
	dir := t.TempDir()
	writeFolder(t, dir, helloFiles(t, "0.1.0", ""))
	src := installer.Source{
		Repo:   portreleases.Repo{Owner: "acme", Name: "cv-hello"},
		Folder: &portreleases.LocalFolder{Dir: dir},
	}
	plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Developer {
		t.Fatal("folder plan is not developer")
	}
	if err := h.bio.Script(biometric.Approved, biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := h.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Hello 0.1.0 to vault prod."); err != nil {
		t.Fatal(err)
	}
	writeFolder(t, dir, helloFiles(t, "0.1.0", "networkRules:\n  static:\n    - github.com:443\n"))
	up, err := h.ins.Update(context.Background(), "prod", "hello")
	if err != nil {
		t.Fatal(err)
	}
	if !up.NeedsApproval || !reflect.DeepEqual(up.Diff.NewHosts, []string{"github.com:443"}) {
		t.Fatalf("update = %+v", up)
	}
	if err := h.ins.Apply(context.Background(), up.Plan, installer.Choices{}, "Update Hello in vault prod. Add github.com:443."); err != nil {
		t.Fatal(err)
	}
	list, err := h.rules.List("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Host != "github.com:443" {
		t.Fatalf("rules = %+v", list)
	}
	_, err = h.ins.Update(context.Background(), "prod", "hello")
	if !errors.Is(err, installer.ErrCurrent) {
		t.Fatalf("second update = %v", err)
	}
}

func TestRemove(t *testing.T) {
	t.Parallel()
	h := newHarness(t, false)
	files := helloFiles(t, "0.1.0", "networkRules:\n  static:\n    - github.com:443\n")
	src := h.publish(t, files, true)
	plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.bio.Script(biometric.Approved, biometric.Cancelled, biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := h.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Hello 0.1.0 to vault prod."); err != nil {
		t.Fatal(err)
	}
	err = h.ins.Remove(context.Background(), "prod", "hello", "Remove Hello from vault prod.")
	if !errors.Is(err, installer.ErrNotApproved) {
		t.Fatalf("cancel = %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.root, "plugins", "prod", "hello", "0.1.0", "cvplugin.yaml")); err != nil {
		t.Fatal(err)
	}
	list, err := h.rules.List("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("rules after cancel = %+v", list)
	}
	if err := h.ins.Remove(context.Background(), "prod", "hello", "Remove Hello from vault prod."); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.root, "plugins", "prod", "hello")); !os.IsNotExist(err) {
		t.Fatalf("files remain: %v", err)
	}
	recs, err := h.ins.Installed("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 0 {
		t.Fatalf("installed = %+v", recs)
	}
	list, err = h.rules.List("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("rules = %+v", list)
	}
	rows, err := h.log.Query(audit.Filter{Kind: installer.EventRemove}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Plugin != "hello" {
		t.Fatalf("audit = %+v", rows)
	}
	err = h.ins.Remove(context.Background(), "prod", "hello", "Remove Hello from vault prod.")
	if !errors.Is(err, installer.ErrNotInstalled) {
		t.Fatalf("second remove = %v", err)
	}
	if len(h.bio.Requests()) != 3 {
		t.Fatalf("prompts = %d", len(h.bio.Requests()))
	}
}

func TestCancel(t *testing.T) {
	t.Parallel()
	tests := []biometric.Result{biometric.Cancelled, biometric.TimedOut, biometric.Unavailable}
	for _, res := range tests {
		t.Run(string(res), func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, false)
			src := h.publish(t, helloFiles(t, "0.1.0", ""), false)
			plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := h.bio.Script(res); err != nil {
				t.Fatal(err)
			}
			err = h.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Hello 0.1.0 to vault prod.")
			if !errors.Is(err, installer.ErrNotApproved) {
				t.Fatalf("error = %v", err)
			}
			if _, err := os.Stat(filepath.Join(h.root, "plugins", "prod", "hello")); !os.IsNotExist(err) {
				t.Fatalf("files written: %v", err)
			}
			recs, err := h.ins.Installed("prod")
			if err != nil {
				t.Fatal(err)
			}
			if len(recs) != 0 {
				t.Fatalf("installed = %+v", recs)
			}
			rows, err := h.log.Query(audit.Filter{Kind: installer.EventInstall}, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 0 {
				t.Fatalf("audit = %+v", rows)
			}
		})
	}
}

func TestPromptDoesNotHoldLock(t *testing.T) {
	t.Parallel()
	h := newHarness(t, false)
	src := h.publish(t, helloFiles(t, "0.1.0", ""), false)
	plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	h.bio.SetOnPrompt(func(biometric.Request) {
		recs, err := h.ins.Installed("prod")
		if err != nil {
			t.Errorf("Installed during prompt: %v", err)
		}
		if len(recs) != 0 {
			t.Errorf("installed during prompt = %+v", recs)
		}
	})
	if err := h.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Hello 0.1.0 to vault prod."); err != nil {
		t.Fatal(err)
	}
}

type harness struct {
	t       *testing.T
	root    string
	bio     *fakebio.Approver
	log     *audit.Log
	rules   *rules.Store
	ins     *installer.Installer
	rel     *portreleases.GitHub
	srv     *fakereleases.Server
	quiet   bool
	sources *toolsrc.Resolver
	app     string
	// folderOK is Config.FolderAllowed. Nil leaves it unset.
	folderOK func(context.Context) error
}

func newHarness(t *testing.T, quiet bool) *harness {
	t.Helper()
	h := &harness{t: t, root: t.TempDir(), bio: fakebio.New(), quiet: quiet}
	h.reopen(t, nil, quiet)
	return h
}

func (h *harness) reopen(t *testing.T, sources *toolsrc.Resolver, quiet bool) {
	t.Helper()
	h.sources = sources
	h.quiet = quiet
	dir := t.TempDir()
	clk := testClock
	lg, err := audit.Open(filepath.Join(dir, "audit"), audit.WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}
	h.log = lg
	rbio := fakebio.New()
	st, err := rules.Open(filepath.Join(dir, "rules"), rbio, func(string) (*audit.Log, error) {
		return lg, nil
	}, rules.WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}
	h.rules = st
	h.openInstaller(t)
}

func (h *harness) openInstaller(t *testing.T) {
	t.Helper()
	ins, err := installer.Open(installer.Config{
		Root:         h.root,
		Approver:     h.bio,
		Rules:        h.rules,
		Logs:         func(string) (*audit.Log, error) { return h.log, nil },
		Arch:         "arm64",
		Sources:      h.sources,
		Releases:     h.rel,
		QuietUpdates: h.quiet,
		Clock:        testClock,
		AppVersion:   h.app,

		FolderAllowed: h.folderOK,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.ins = ins
}

func testClock() time.Time {
	return time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)
}

func (h *harness) publish(t *testing.T, files map[string][]byte, folder bool) installer.Source {
	t.Helper()
	if folder {
		dir := t.TempDir()
		writeFolder(t, dir, files)
		return installer.Source{
			Repo:   portreleases.Repo{Owner: "acme", Name: "cv-hello"},
			Folder: &portreleases.LocalFolder{Dir: dir},
		}
	}
	return h.publishRepo(t, "acme", "cv-hello", "v0.1.0", files)
}

func (h *harness) publishRepo(t *testing.T, owner, name, tag string, files map[string][]byte) installer.Source {
	t.Helper()
	h.publishVersionsRepo(t, owner, name, map[string]map[string][]byte{tag: files}, true, "")
	return installer.Source{
		Repo:   portreleases.Repo{Owner: owner, Name: name},
		Client: h.rel,
		Tag:    tag,
	}
}

func (h *harness) publishVersions(t *testing.T, versions map[string]map[string][]byte) {
	t.Helper()
	h.publishVersionsRepo(t, "acme", "cv-hello", versions, true, "")
}

func (h *harness) publishTampered(t *testing.T, files map[string][]byte) installer.Source {
	t.Helper()
	h.publishVersionsRepo(t, "acme", "cv-hello", map[string]map[string][]byte{"v0.1.0": files}, true, "plugin.wasm")
	return installer.Source{
		Repo:   portreleases.Repo{Owner: "acme", Name: "cv-hello"},
		Client: h.rel,
		Tag:    "v0.1.0",
	}
}

func (h *harness) publishMutable(t *testing.T, files map[string][]byte) installer.Source {
	t.Helper()
	h.publishVersionsRepo(t, "acme", "cv-hello", map[string]map[string][]byte{"v0.1.0": files}, false, "")
	return installer.Source{
		Repo:   portreleases.Repo{Owner: "acme", Name: "cv-hello"},
		Client: h.rel,
		Tag:    "v0.1.0",
	}
}

func (h *harness) publishVersionsRepo(t *testing.T, owner, name string, versions map[string]map[string][]byte, immutable bool, tamper string) {
	t.Helper()
	var rels []fakereleases.ReleaseConfig
	for tag, files := range versions {
		var assets []fakereleases.AssetConfig
		for file, body := range files {
			asset := fakereleases.AssetConfig{Name: file, Body: body}
			if file == tamper {
				asset.Sum = strings.Repeat("ab", 32)
			}
			assets = append(assets, asset)
		}
		rels = append(rels, fakereleases.ReleaseConfig{Tag: tag, Immutable: immutable, Assets: assets})
	}
	srv, err := fakereleases.New(fakereleases.Config{
		Repos: []fakereleases.RepoConfig{{
			Owner: owner, Name: name, ID: 42, Releases: rels,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	h.srv = srv
	h.rel = &portreleases.GitHub{
		BaseURL:     srv.URL(),
		Client:      srv.Client(),
		ExpectedIDs: map[string]int64{owner + "/" + name: 42},
	}
	// Update reads the repository through the installer's client.
	h.openInstaller(t)
}

func helloFiles(t *testing.T, version, extra string) map[string][]byte {
	t.Helper()
	raw, err := os.ReadFile(samplePath())
	if err != nil {
		t.Fatal(err)
	}
	wasm := readTestdata(t, "plugin.wasm")
	daemon := readTestdata(t, "hellod-linux-arm64")
	text := string(raw)
	text = strings.Replace(text, `version: "0.1.0"`, fmt.Sprintf("version: %q", version), 1)
	ph := portreleases.PlaceholderDigest
	if strings.Count(text, ph) != 2 {
		t.Fatalf("placeholders = %d", strings.Count(text, ph))
	}
	text = strings.Replace(text, ph, "sha256:"+sumHex(wasm), 1)
	text = strings.Replace(text, ph, "sha256:"+sumHex(daemon), 1)
	if extra != "" {
		text += "\n" + extra
	}
	return map[string][]byte{
		"cvplugin.yaml":      []byte(text),
		"plugin.wasm":        wasm,
		"hellod-linux-arm64": daemon,
	}
}

func writeFolder(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	// Replace the directory contents so a later Update sees the new release.
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	var sums strings.Builder
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	// Stable order is not required by the verifier.
	for _, name := range names {
		fmt.Fprintf(&sums, "%s  %s\n", sumHex(files[name]), name)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func samplePath() string {
	return filepath.Join("..", "..", "docs", "rewrite", "samples", "manifests", "hello.cvplugin.yaml")
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func sumHex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func toolNames(tools []resolver.Locked) []string {
	out := make([]string, 0, len(tools))
	for _, tool := range tools {
		out = append(out, tool.Name)
	}
	return out
}

func nonNil(ss []string) []string {
	if ss == nil {
		return []string{}
	}
	return ss
}

func TestReservedCatalogID(t *testing.T) {
	t.Parallel()
	h := newHarness(t, false)
	files := helloFiles(t, "0.1.0", "")
	text := strings.Replace(string(files["cvplugin.yaml"]), "id: hello", "id: git", 1)
	files["cvplugin.yaml"] = []byte(text)
	src := h.publish(t, files, true)
	_, err := h.ins.Plan(context.Background(), src, "prod", nil)
	if !errors.Is(err, installer.ErrPublisher) {
		t.Fatalf("err = %v, want ErrPublisher", err)
	}
	if !strings.Contains(err.Error(), "git") || !strings.Contains(err.Error(), installer.OfficialRepository) {
		t.Fatalf("error %v", err)
	}
}

func TestPublisherPinAcrossVaults(t *testing.T) {
	t.Parallel()
	h := newHarness(t, false)
	files := helloFiles(t, "0.1.0", "")
	src := h.publish(t, files, true)
	plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := h.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Hello."); err != nil {
		t.Fatal(err)
	}

	other := helloFiles(t, "0.1.0", "")
	text := strings.Replace(string(other["cvplugin.yaml"]), helloRepo, "github.com/other/cv-hello", 1)
	other["cvplugin.yaml"] = []byte(text)
	dir := t.TempDir()
	writeFolder(t, dir, other)
	src = installer.Source{
		Repo:   portreleases.Repo{Owner: "other", Name: "cv-hello"},
		Folder: &portreleases.LocalFolder{Dir: dir},
	}
	_, err = h.ins.Plan(context.Background(), src, "dev", nil)
	if !errors.Is(err, installer.ErrPublisher) {
		t.Fatalf("err = %v, want ErrPublisher", err)
	}
	if !strings.Contains(err.Error(), helloRepo) || !strings.Contains(err.Error(), "github.com/other/cv-hello") {
		t.Fatalf("error %v does not name both repositories", err)
	}
}

func TestMinApp(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		app    string
		minApp string
		want   string
	}{
		{name: "older app refused", app: "0.8.0", minApp: "0.9.0", want: "Hello 0.1.0 needs Credential Vault 0.9.0 or newer; this is 0.8.0. Update Credential Vault first."},
		{name: "pre-release of minApp refused", app: "0.9.0-rc.1", minApp: "0.9.0", want: "needs Credential Vault 0.9.0 or newer; this is 0.9.0-rc.1"},
		{name: "same app", app: "0.9.0", minApp: "0.9.0"},
		{name: "newer app", app: "1.0.0", minApp: "0.9.0"},
		{name: "dev build skips", app: "dev", minApp: "99.0.0"},
		{name: "unknown version skips", app: "", minApp: "99.0.0"},
		{name: "no minApp", app: "0.1.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := &harness{t: t, root: t.TempDir(), bio: fakebio.New(), app: tt.app}
			h.reopen(t, nil, false)
			extra := ""
			if tt.minApp != "" {
				extra = "minApp: \"" + tt.minApp + "\"\n"
			}
			src := h.publish(t, helloFiles(t, "0.1.0", extra), false)
			_, err := h.ins.Plan(context.Background(), src, "prod", nil)
			if tt.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, installer.ErrAppTooOld) {
				t.Fatalf("plan = %v, want ErrAppTooOld", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tt.want)
			}
		})
	}
}

func TestUpdateRefusesNewerMinApp(t *testing.T) {
	t.Parallel()
	h := &harness{t: t, root: t.TempDir(), bio: fakebio.New(), app: "0.8.0"}
	h.reopen(t, nil, true)
	v1 := helloFiles(t, "0.1.0", "")
	v2 := helloFiles(t, "0.2.0", "minApp: \"0.9.0\"\n")
	h.publishVersions(t, map[string]map[string][]byte{"v0.1.0": v1, "v0.2.0": v2})
	src := installer.Source{
		Repo:   portreleases.Repo{Owner: "acme", Name: "cv-hello"},
		Client: h.rel,
		Tag:    "v0.1.0",
	}
	plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := h.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Hello 0.1.0 to vault prod."); err != nil {
		t.Fatal(err)
	}
	_, err = h.ins.Update(context.Background(), "prod", "hello")
	if !errors.Is(err, installer.ErrAppTooOld) || !strings.Contains(err.Error(), "Hello 0.2.0 needs Credential Vault 0.9.0 or newer; this is 0.8.0. Update Credential Vault first.") {
		t.Fatalf("update = %v", err)
	}
	recs, err := h.ins.Installed("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Version != "0.1.0" {
		t.Fatalf("installed = %+v", recs)
	}
}

// installFolder installs Hello 0.1.0 from a new folder and returns the folder.
func (h *harness) installFolder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFolder(t, dir, helloFiles(t, "0.1.0", ""))
	src := installer.Source{
		Repo:   portreleases.Repo{Owner: "acme", Name: "cv-hello"},
		Folder: &portreleases.LocalFolder{Dir: dir},
	}
	plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := h.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Hello 0.1.0 to vault prod."); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestFolderUpdateAsksTheSwitch(t *testing.T) {
	t.Parallel()
	var off error
	asked := 0
	h := &harness{t: t, root: t.TempDir(), bio: fakebio.New(), app: "0.9.0"}
	h.folderOK = func(context.Context) error { asked++; return off }
	h.reopen(t, nil, false)
	dir := h.installFolder(t)
	if asked == 0 {
		t.Fatal("a first install from a folder did not ask the switch")
	}

	// The folder changes after the switch is turned off.
	writeFolder(t, dir, helloFiles(t, "0.2.0", "networkRules:\n  static:\n    - github.com:443\n"))
	off = errors.New("the switch is off")
	_, err := h.ins.Update(context.Background(), "prod", "hello")
	if !errors.Is(err, installer.ErrFolderOff) || !errors.Is(err, off) {
		t.Fatalf("update with the switch off = %v, want ErrFolderOff", err)
	}
	src := installer.Source{
		Repo:   portreleases.Repo{Owner: "acme", Name: "cv-hello"},
		Folder: &portreleases.LocalFolder{Dir: dir},
	}
	if _, err := h.ins.Plan(context.Background(), src, "dev", nil); !errors.Is(err, installer.ErrFolderOff) {
		t.Fatalf("plan with the switch off = %v, want ErrFolderOff", err)
	}
	recs, err := h.ins.Installed("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Version != "0.1.0" {
		t.Fatalf("installed = %+v", recs)
	}

	// On again, the same update is planned.
	off = nil
	up, err := h.ins.Update(context.Background(), "prod", "hello")
	if err != nil || up.Plan.Version != "0.2.0" {
		t.Fatalf("update with the switch on = %+v, %v", up.Plan.Version, err)
	}
}

func TestFolderUpdateWithoutSwitch(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		app     string
		refused bool
	}{
		{app: "0.9.0", refused: true},
		{app: "dev"},
		{app: ""},
	} {
		t.Run("app "+tt.app, func(t *testing.T) {
			t.Parallel()
			h := &harness{t: t, root: t.TempDir(), bio: fakebio.New(), app: tt.app}
			h.reopen(t, nil, false)
			dir := h.installFolder(t)
			writeFolder(t, dir, helloFiles(t, "0.2.0", ""))
			_, err := h.ins.Update(context.Background(), "prod", "hello")
			if tt.refused != errors.Is(err, installer.ErrFolderOff) || (!tt.refused && err != nil) {
				t.Fatalf("update = %v, refused want %v", err, tt.refused)
			}
		})
	}
}

// officialFolder is a folder whose manifest says it is the catalog's Git.
func officialFolder(t *testing.T, dir, version string) installer.Source {
	t.Helper()
	files := helloFiles(t, version, "")
	text := strings.Replace(string(files["cvplugin.yaml"]), "id: hello", "id: git", 1)
	text = strings.Replace(text, "repository: "+helloRepo, "repository: "+installer.OfficialRepository+"\npath: plugins/git", 1)
	files["cvplugin.yaml"] = []byte(text)
	writeFolder(t, dir, files)
	return installer.Source{
		Repo:   portreleases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/git"},
		Folder: &portreleases.LocalFolder{Dir: dir},
	}
}

func TestFolderCannotClaimCatalogID(t *testing.T) {
	t.Parallel()
	allow := func(context.Context) error { return nil }

	release := &harness{t: t, root: t.TempDir(), bio: fakebio.New(), app: "0.9.0", folderOK: allow}
	release.reopen(t, nil, false)
	_, err := release.ins.Plan(context.Background(), officialFolder(t, t.TempDir(), "0.1.0"), "prod", nil)
	if !errors.Is(err, installer.ErrPublisher) || !strings.Contains(err.Error(), "from a folder") {
		t.Fatalf("plan in a release build = %v, want ErrPublisher", err)
	}

	// A development build may, and what it installed is not updated from
	// the folder by a release build afterwards.
	dev := &harness{t: t, root: t.TempDir(), bio: fakebio.New(), app: "dev", folderOK: allow}
	dev.reopen(t, nil, false)
	src := officialFolder(t, t.TempDir(), "0.1.0")
	plan, err := dev.ins.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.bio.Script(biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := dev.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Git 0.1.0 to vault prod."); err != nil {
		t.Fatal(err)
	}
	recs, err := dev.ins.Installed("prod")
	if err != nil || len(recs) != 1 || !recs[0].Developer {
		t.Fatalf("installed = %+v, %v", recs, err)
	}
	if !dev.ins.Official(recs[0]) {
		t.Fatal("a development build does not count its folder Git as official")
	}

	dev.app = "0.9.0"
	dev.openInstaller(t)
	if dev.ins.Official(recs[0]) {
		t.Fatal("a release build counts a folder Git as official")
	}
	officialFolder(t, src.Folder.Dir, "0.2.0")
	_, err = dev.ins.Update(context.Background(), "prod", "git")
	if !errors.Is(err, installer.ErrPublisher) {
		t.Fatalf("update in a release build = %v, want ErrPublisher", err)
	}
}

func TestOfficial(t *testing.T) {
	t.Parallel()
	h := &harness{t: t, root: t.TempDir(), bio: fakebio.New(), app: "0.9.0"}
	h.reopen(t, nil, false)
	tests := []struct {
		name string
		rec  installer.Record
		want bool
	}{
		{name: "catalog release", rec: installer.Record{ID: "git", Repository: installer.OfficialRepository}, want: true},
		{name: "catalog id from a folder", rec: installer.Record{ID: "git", Repository: installer.OfficialRepository, Developer: true}},
		{name: "catalog id, other repository", rec: installer.Record{ID: "git", Repository: helloRepo}},
		{name: "other id, official repository", rec: installer.Record{ID: "hello", Repository: installer.OfficialRepository}},
	}
	for _, tt := range tests {
		if got := h.ins.Official(tt.rec); got != tt.want {
			t.Errorf("%s: official = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// An update is compared with the installed copy only when that copy is the
// one that was installed. A cvplugin.yaml edited on disk to already list
// the new release's addresses does not make them "not new": everything
// counts as new, the plan says the copy was changed, and the update is
// never applied without an approval.
func TestUpdateDoesNotBelieveAChangedInstalledCopy(t *testing.T) {
	t.Parallel()
	h := newHarness(t, true)
	const one = "networkRules:\n  static:\n    - github.com:443\n"
	const two = "networkRules:\n  static:\n    - github.com:443\n    - api.github.com:443\n"
	h.publishVersions(t, map[string]map[string][]byte{"v0.1.0": helloFiles(t, "0.1.0", one), "v0.2.0": helloFiles(t, "0.2.0", two)})
	src := installer.Source{Repo: portreleases.Repo{Owner: "acme", Name: "cv-hello"}, Client: h.rel, Tag: "v0.1.0"}
	plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.bio.Script(biometric.Approved, biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := h.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Hello 0.1.0 to vault prod."); err != nil {
		t.Fatal(err)
	}
	// Another program gives the installed manifest the new release's
	// addresses, so that the update would seem to add nothing.
	installed := filepath.Join(h.root, "plugins", "prod", "hello", "0.1.0", "cvplugin.yaml")
	if err := os.WriteFile(installed, helloFiles(t, "0.1.0", two)["cvplugin.yaml"], 0o600); err != nil {
		t.Fatal(err)
	}
	up, err := h.ins.Update(context.Background(), "prod", "hello")
	if err != nil {
		t.Fatalf("a changed installed copy failed the update: %v", err)
	}
	if up.Applied || !up.NeedsApproval {
		t.Fatalf("applied %v, needs approval %v: want an approval", up.Applied, up.NeedsApproval)
	}
	if !up.Plan.InstalledChanged {
		t.Fatal("the plan does not say the installed copy was changed")
	}
	if up.Plan.NewHosts != 2 || len(up.Diff.NewHosts) != 2 {
		t.Fatalf("new hosts = %d %v, want both of the release's", up.Plan.NewHosts, up.Diff.NewHosts)
	}
	if err := h.ins.Apply(context.Background(), up.Plan, installer.Choices{}, "Update Hello"); err != nil {
		t.Fatal(err)
	}
	recs, err := h.ins.Installed("prod")
	if err != nil || len(recs) != 1 || recs[0].Version != "0.2.0" {
		t.Fatalf("installed = %+v, %v", recs, err)
	}
}

// An installed copy that is changed after the update was planned, and
// before it is applied, stops the update: what the approval said it adds
// was worked out from another file.
func TestUpdateStopsWhenInstalledCopyChangesAfterPlan(t *testing.T) {
	t.Parallel()
	h := newHarness(t, false)
	const one = "networkRules:\n  static:\n    - github.com:443\n"
	h.publishVersions(t, map[string]map[string][]byte{"v0.1.0": helloFiles(t, "0.1.0", one), "v0.2.0": helloFiles(t, "0.2.0", one)})
	src := installer.Source{Repo: portreleases.Repo{Owner: "acme", Name: "cv-hello"}, Client: h.rel, Tag: "v0.1.0"}
	plan, err := h.ins.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.bio.Script(biometric.Approved, biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := h.ins.Apply(context.Background(), plan, installer.Choices{}, "Add Hello 0.1.0 to vault prod."); err != nil {
		t.Fatal(err)
	}
	up, err := h.ins.Update(context.Background(), "prod", "hello")
	if err != nil {
		t.Fatal(err)
	}
	if up.Plan.InstalledChanged {
		t.Fatal("an untouched installed copy was reported as changed")
	}
	installed := filepath.Join(h.root, "plugins", "prod", "hello", "0.1.0", "cvplugin.yaml")
	raw, err := os.ReadFile(installed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(installed, append(raw, []byte("\n# edited\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	err = h.ins.Apply(context.Background(), up.Plan, installer.Choices{}, "Update Hello")
	if !errors.Is(err, installer.ErrConflict) {
		t.Fatalf("apply after the installed copy changed: %v, want ErrConflict", err)
	}
	recs, err := h.ins.Installed("prod")
	if err != nil || len(recs) != 1 || recs[0].Version != "0.1.0" {
		t.Fatalf("installed = %+v, %v", recs, err)
	}
}

// ApplyAll asks once for all of its updates and writes nothing without that.
// One that can't be written does not stop the others.
func TestApplyAll(t *testing.T) {
	t.Parallel()
	h := newHarness(t, false)
	h.publishVersions(t, map[string]map[string][]byte{
		"v0.1.0": helloFiles(t, "0.1.0", ""), "v0.2.0": helloFiles(t, "0.2.0", ""),
	})
	src := installer.Source{Repo: portreleases.Repo{Owner: "acme", Name: "cv-hello"}, Client: h.rel, Tag: "v0.1.0"}
	ctx := context.Background()
	var ups []installer.InstallPlan
	for _, vault := range []string{"prod", "dev"} {
		plan, err := h.ins.Plan(ctx, src, vault, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.ins.ApplyAll(ctx, []installer.InstallPlan{plan}, "Add", nil); err == nil {
			t.Fatal("an install went in as an update")
		}
		if err := h.bio.Script(biometric.Approved); err != nil {
			t.Fatal(err)
		}
		if err := h.ins.Apply(ctx, plan, installer.Choices{}, "Add Hello"); err != nil {
			t.Fatal(err)
		}
		up, err := h.ins.Update(ctx, vault, "hello")
		if err != nil {
			t.Fatal(err)
		}
		ups = append(ups, up.Plan)
	}
	none := func(int, func() error) { t.Error("written without approval") }
	for _, bad := range [][]installer.InstallPlan{nil, ups, {ups[0], ups[0]}, {{ID: "hello", Vault: "prod"}}} {
		if err := h.ins.ApplyAll(ctx, bad, "Update", none); err == nil || errors.Is(err, installer.ErrNotApproved) {
			t.Fatalf("%d plans: %v", len(bad), err)
		}
	}
	if err := h.bio.Script(biometric.Cancelled, biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := h.ins.ApplyAll(ctx, ups[:1], "Update", none); !errors.Is(err, installer.ErrNotApproved) {
		t.Fatalf("cancelled: %v", err)
	}
	var first, again error
	if err := h.ins.ApplyAll(ctx, ups[:1], "Update", func(_ int, write func() error) { first, again = write(), write() }); err != nil {
		t.Fatal(err)
	}
	recs, err := h.ins.Installed("prod")
	if first != nil || !errors.Is(again, installer.ErrUsed) || err != nil || len(recs) != 1 || recs[0].Version != "0.2.0" {
		t.Fatalf("wrote %v, then %v; installed %+v, %v", first, again, recs, err)
	}
}
