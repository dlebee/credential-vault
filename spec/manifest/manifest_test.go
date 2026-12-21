package manifest

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	base  = `manifest: 1
id: hello
name: Hello
version: "0.1.0"
protocol: cv.plugin.v1
author: Acme
repository: github.com/acme/cv-hello
assets:
  plugin.wasm: "sha256:` + hex64 + `"
`
)

func TestParseMinimal(t *testing.T) {
	m := mustParse(t, base)
	if m.Manifest != FormatVersion || m.ID != "hello" || m.Name != "Hello" || m.Version != "0.1.0" {
		t.Fatalf("identity = %+v", m)
	}
	if m.Protocol != ProtocolV1 || m.Author != "Acme" || m.Repository != "github.com/acme/cv-hello" {
		t.Fatalf("header = %+v", m)
	}
	if m.Path != "" || m.Description != "" || m.License != "" {
		t.Fatalf("optional fields = %+v", m)
	}
	if m.Assets["plugin.wasm"] != "sha256:"+hex64 {
		t.Fatalf("assets = %#v", m.Assets)
	}
	if err := m.CheckTag("v0.1.0"); err != nil {
		t.Fatal(err)
	}
	if err := m.CheckTag("v0.1.1"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("CheckTag wrong tag: %v", err)
	}
}

func TestParseUpperHexAndPlaceholder(t *testing.T) {
	upper := strings.Replace(base, hex64, strings.ToUpper(hex64), 1)
	if _, err := Parse([]byte(upper)); err != nil {
		t.Fatal(err)
	}
	placeholder := strings.Replace(base, "sha256:"+hex64, "sha256:\u2026", 1)
	if _, err := Parse([]byte(placeholder)); err != nil {
		t.Fatal(err)
	}
	dotted := strings.Replace(base, "sha256:"+hex64, "sha256:...", 1)
	if _, err := Parse([]byte(dotted)); err == nil {
		t.Fatal("three ascii dots accepted as a digest")
	}
}

func TestLeadingDocumentStart(t *testing.T) {
	mustParse(t, "---\n"+base)
}

func TestKitchenSink(t *testing.T) {
	const doc = `manifest: 1
id: kitchen
name: Kitchen Sink
version: "1.2.3"
protocol: cv.plugin.v1
author: Test Author
repository: github.com/acme/cv-kitchen
path: plugins/kitchen
description: One line
license: Apache-2.0
tools:
  known: ">=1.2 <2"
  pinned:
    version: "3.4.1"
    url: "https://example.com/pinned-3.4.1.tar.gz"
    sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  sourced:
    version: "^2.1"
    from: "github:acme/mytool"
    optional: true
    description: Optional sourced tool
    suggest: kitchen
variables:
  hosts:
    description: Hosts
    type: host
    list: true
    choices:
      - example.com
      - "*.example.com"
    custom: true
  label:
    description: Label
    type: text
    custom: true
    pattern: "^[a-z]+$"
  port:
    description: Port
    type: number
    custom: false
    choices: ["443", "8443"]
daemons:
  web:
    channels:
      api:
        type: tcp
        tls: true
      plain:
        type: tcp
        tls: false
      ssh:
        type: unix
  helper: {}
exports:
  - "out/{{label}}.txt"
  - "per/{{vault}}-{{plugin}}"
  - "h/{{hosts}}"
networkRules:
  static:
    - api.example.com:443
    - "{{hosts}}:8443"
    - "cdn.example.com:{{port}}"
  dynamic: true
assets:
  plugin.wasm: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  web-linux-arm64: "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
  web-linux-amd64: "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
  helper-linux-arm64: "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
  icon.png: "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
`
	m := mustParse(t, doc)
	if err := m.CheckTag("plugins/kitchen/v1.2.3"); err != nil {
		t.Fatal(err)
	}
	if err := m.CheckTag("v1.2.3"); err == nil {
		t.Fatal("pathless tag accepted")
	}
	if m.Tools["known"].Version != ">=1.2 <2" || m.Tools["known"].Optional {
		t.Fatalf("known tool = %+v", m.Tools["known"])
	}
	pin := m.Tools["pinned"]
	if pin.Version != "3.4.1" || pin.URL == "" || pin.SHA256 == "" || pin.From != "" {
		t.Fatalf("pinned tool = %+v", pin)
	}
	src := m.Tools["sourced"]
	if !src.Optional || src.Suggest != "kitchen" || src.From != "github:acme/mytool" || src.Description == "" {
		t.Fatalf("sourced tool = %+v", src)
	}
	if !m.Variables["hosts"].List || !m.Variables["hosts"].Custom || m.Variables["hosts"].Type != VarHost {
		t.Fatalf("hosts = %+v", m.Variables["hosts"])
	}
	if len(m.Variables["hosts"].Choices) != 2 || m.Variables["port"].Type != VarNumber || m.Variables["port"].Custom {
		t.Fatalf("variables = %#v", m.Variables)
	}
	if m.Daemons["web"].Channels["api"].Type != ChannelTCP || !m.Daemons["web"].Channels["api"].TLS {
		t.Fatalf("api = %+v", m.Daemons["web"].Channels["api"])
	}
	if m.Daemons["web"].Channels["plain"].TLS || m.Daemons["web"].Channels["ssh"].Type != ChannelUnix {
		t.Fatalf("channels = %#v", m.Daemons["web"].Channels)
	}
	if m.Daemons["helper"].Channels != nil {
		t.Fatalf("helper = %+v", m.Daemons["helper"])
	}
	if m.NetworkRules == nil || !m.NetworkRules.Dynamic || len(m.NetworkRules.Static) != 3 {
		t.Fatalf("rules = %+v", m.NetworkRules)
	}
	vars := map[string][]string{
		"label": {"ab"},
		"hosts": {"example.com", "git.example.com"},
		"port":  {"443"},
	}
	exports, err := m.ExpandExports("prod", "kitchen", vars)
	if err != nil {
		t.Fatal(err)
	}
	wantExports := []string{"out/ab.txt", "per/prod-kitchen", "h/example.com", "h/git.example.com"}
	if !sameStrings(exports, wantExports) {
		t.Fatalf("exports = %#v", exports)
	}
	rules, err := m.ExpandStaticRules(vars)
	if err != nil {
		t.Fatal(err)
	}
	wantRules := []string{
		"api.example.com:443",
		"example.com:8443",
		"git.example.com:8443",
		"cdn.example.com:443",
	}
	if !sameStrings(rules, wantRules) {
		t.Fatalf("rules = %#v", rules)
	}

	if _, err := m.ExpandExports("prod", "other", vars); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("plugin mismatch: %v", err)
	}
	if _, err := m.ExpandExports("../x", "kitchen", vars); err == nil {
		t.Fatal("bad vault name accepted")
	}
	badPort := map[string][]string{"label": {"ab"}, "hosts": {"example.com"}, "port": {"80"}}
	if _, err := m.ExpandStaticRules(badPort); err == nil || !strings.Contains(err.Error(), "choices") {
		t.Fatalf("port outside choices: %v", err)
	}
	twoPorts := map[string][]string{"label": {"ab"}, "hosts": {"example.com"}, "port": {"443", "8443"}}
	if _, err := m.ExpandExports("prod", "kitchen", twoPorts); err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("non-list with two values: %v", err)
	}
	badLabel := map[string][]string{"label": {"AB"}, "hosts": {"example.com"}, "port": {"443"}}
	if _, err := m.ExpandExports("prod", "kitchen", badLabel); err == nil || !strings.Contains(err.Error(), "pattern") {
		t.Fatalf("pattern: %v", err)
	}
	star := map[string][]string{"label": {"ab"}, "hosts": {"*"}, "port": {"443"}}
	if _, err := m.ExpandStaticRules(star); err == nil || !strings.Contains(err.Error(), "bare") {
		t.Fatalf("bare star value: %v", err)
	}
	emptyHosts := map[string][]string{"label": {"ab"}, "hosts": {}, "port": {"443"}}
	got, err := m.ExpandExports("prod", "kitchen", emptyHosts)
	if err != nil {
		t.Fatal(err)
	}
	if !sameStrings(got, []string{"out/ab.txt", "per/prod-kitchen"}) {
		t.Fatalf("empty list exports = %#v", got)
	}
	gotRules, err := m.ExpandStaticRules(emptyHosts)
	if err != nil {
		t.Fatal(err)
	}
	if !sameStrings(gotRules, []string{"api.example.com:443", "cdn.example.com:443"}) {
		t.Fatalf("empty list rules = %#v", gotRules)
	}
}

func TestExpandProduct(t *testing.T) {
	const doc = `manifest: 1
id: combo
name: Combo
version: "0.1.0"
protocol: cv.plugin.v1
author: Acme
repository: github.com/acme/cv-combo
variables:
  a:
    description: A
    type: text
    list: true
    custom: true
  b:
    description: B
    type: text
    list: true
    custom: true
exports:
  - "{{a}}-{{b}}"
  - "{{a}}-{{a}}"
assets:
  plugin.wasm: "sha256:` + hex64 + `"
`
	m := mustParse(t, doc)
	got, err := m.ExpandExports("prod", "combo", map[string][]string{
		"a": {"a1", "a2"},
		"b": {"b1", "b2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a1-b1", "a1-b2", "a2-b1", "a2-b2", "a1-a1", "a2-a2"}
	if !sameStrings(got, want) {
		t.Fatalf("got %#v", got)
	}
}

func TestExpandDuplicateAndVaultRule(t *testing.T) {
	const dup = `manifest: 1
id: dup
name: Dup
version: "0.1.0"
protocol: cv.plugin.v1
author: Acme
repository: github.com/acme/cv-dup
variables:
  name:
    description: Name
    type: text
    custom: true
exports:
  - "a/{{name}}"
  - "a/x"
assets:
  plugin.wasm: "sha256:` + hex64 + `"
`
	m := mustParse(t, dup)
	_, err := m.ExpandExports("prod", "dup", map[string][]string{"name": {"x"}})
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate expansion: %v", err)
	}

	const vaultRule = `manifest: 1
id: vaulty
name: Vaulty
version: "0.1.0"
protocol: cv.plugin.v1
author: Acme
repository: github.com/acme/cv-vaulty
networkRules:
  static:
    - "{{vault}}.example.com:443"
assets:
  plugin.wasm: "sha256:` + hex64 + `"
`
	m = mustParse(t, vaultRule)
	_, err = m.ExpandStaticRules(nil)
	if err == nil || !strings.Contains(err.Error(), "{{vault}}") {
		t.Fatalf("vault in a rule: %v", err)
	}

	const slashDoc = `manifest: 1
id: slash
name: Slash
version: "0.1.0"
protocol: cv.plugin.v1
author: Acme
repository: github.com/acme/cv-slash
variables:
  name:
    description: Name
    type: text
    custom: true
exports:
  - "a/{{name}}"
assets:
  plugin.wasm: "sha256:` + hex64 + `"
`
	m = mustParse(t, slashDoc)
	_, err = m.ExpandExports("prod", "slash", map[string][]string{"name": {"a/b"}})
	if err == nil || !strings.Contains(err.Error(), "path segment") {
		t.Fatalf("slash in export value: %v", err)
	}
}

func TestLocalhostRule(t *testing.T) {
	mustParse(t, idHead("networkRules:\n  static: [\"localhost:443\"]\nassets:\n  plugin.wasm: \"sha256:"+hex64+"\"\n"))
}

func TestSamples(t *testing.T) {
	t.Parallel()
	dir := samplesDir(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no sample manifests")
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		seen[entry.Name()] = true
		t.Run(entry.Name(), func(t *testing.T) {
			t.Parallel()
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			m, err := Parse(data)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			checkSample(t, entry.Name(), m)
		})
	}
	for _, name := range []string{
		"kubernetes.cvplugin.yaml",
		"azure-cli.cvplugin.yaml",
		"github-cli.cvplugin.yaml",
		"git.cvplugin.yaml",
		"digitalocean.cvplugin.yaml",
		"linode.cvplugin.yaml",
		"shell.cvplugin.yaml",
		"hello.cvplugin.yaml",
	} {
		if !seen[name] {
			t.Errorf("missing sample %s", name)
		}
	}
}

func checkSample(t *testing.T, name string, m *Manifest) {
	t.Helper()
	tags := map[string]string{
		"kubernetes.cvplugin.yaml":   "plugins/kubernetes/v0.2.0",
		"azure-cli.cvplugin.yaml":    "plugins/azure-cli/v0.1.0",
		"github-cli.cvplugin.yaml":   "plugins/github-cli/v0.1.0",
		"git.cvplugin.yaml":          "plugins/git/v0.1.0",
		"digitalocean.cvplugin.yaml": "plugins/digitalocean/v0.1.0",
		"linode.cvplugin.yaml":       "plugins/linode/v0.1.0",
		"shell.cvplugin.yaml":        "plugins/shell/v0.1.0",
		"hello.cvplugin.yaml":        "v0.1.0",
	}
	tag, ok := tags[name]
	if !ok {
		t.Fatalf("no expected tag for %s", name)
	}
	if err := m.CheckTag(tag); err != nil {
		t.Fatal(err)
	}
	if err := m.CheckTag(tag + "-nope"); err == nil {
		t.Fatal("mismatched tag accepted")
	}
	switch name {
	case "kubernetes.cvplugin.yaml":
		if m.ID != "kubernetes" || m.Version != "0.2.0" || m.Path != "plugins/kubernetes" {
			t.Fatalf("identity = %+v", m)
		}
		if m.Tools["kubectl"].Version != ">=1.36 <1.40" {
			t.Fatalf("kubectl = %+v", m.Tools["kubectl"])
		}
		ch := m.Daemons["kubed"].Channels["kubectl"]
		if ch.Type != ChannelTCP || !ch.TLS {
			t.Fatalf("channel = %+v", ch)
		}
		if !sameStrings(m.Exports, []string{"kube/config", "kube/{{vault}}.config"}) {
			t.Fatalf("exports = %#v", m.Exports)
		}
		if m.NetworkRules == nil || !m.NetworkRules.Dynamic || !sameStrings(m.NetworkRules.Static, []string{"login.microsoftonline.com:443", "management.azure.com:443", "api.digitalocean.com:443", "api.linode.com:443"}) {
			t.Fatalf("rules = %+v", m.NetworkRules)
		}
		got, err := m.ExpandExports("prod", "kubernetes", nil)
		if err != nil {
			t.Fatal(err)
		}
		if !sameStrings(got, []string{"kube/config", "kube/prod.config"}) {
			t.Fatalf("expanded = %#v", got)
		}
		rules, err := m.ExpandStaticRules(nil)
		if err != nil || len(rules) != 4 {
			t.Fatalf("static = %#v, %v", rules, err)
		}
	case "azure-cli.cvplugin.yaml":
		if m.Tools["az"].Version != ">=2.94 <3" {
			t.Fatalf("az = %+v", m.Tools["az"])
		}
		k := m.Tools["kubelogin"]
		if k.Version != ">=0.2.22 <0.3" || !k.Optional || k.Suggest != "kubernetes" {
			t.Fatalf("kubelogin = %+v", k)
		}
		if k.Description != "Lets kubectl sign in to AKS clusters with your az login" {
			t.Fatalf("description = %q", k.Description)
		}
		want := []string{"login.microsoftonline.com:443", "management.azure.com:443", "graph.microsoft.com:443"}
		if m.NetworkRules == nil || m.NetworkRules.Dynamic || !sameStrings(m.NetworkRules.Static, want) {
			t.Fatalf("rules = %+v", m.NetworkRules)
		}
		if len(m.Daemons["cli"].Channels) != 0 {
			t.Fatalf("cli channels = %#v", m.Daemons["cli"].Channels)
		}
	case "github-cli.cvplugin.yaml":
		if m.Tools["gh"].Version != ">=2.108 <3" {
			t.Fatalf("gh = %+v", m.Tools["gh"])
		}
		want := []string{"github.com:443", "api.github.com:443"}
		if !sameStrings(m.NetworkRules.Static, want) || m.NetworkRules.Dynamic {
			t.Fatalf("rules = %+v", m.NetworkRules)
		}
	case "git.cvplugin.yaml":
		hosts := m.Variables["hosts"]
		if hosts.Type != VarHost || !hosts.List || !hosts.Custom {
			t.Fatalf("hosts = %+v", hosts)
		}
		wantChoices := []string{"github.com", "gitlab.com", "bitbucket.org", "dev.azure.com", "*.visualstudio.com"}
		if !sameStrings(hosts.Choices, wantChoices) {
			t.Fatalf("choices = %#v", hosts.Choices)
		}
		if m.Daemons["proxy"].Channels["git"].Type != ChannelTCP || m.Daemons["proxy"].Channels["git"].TLS {
			t.Fatalf("git channel = %+v", m.Daemons["proxy"].Channels["git"])
		}
		if m.Daemons["agent"].Channels["ssh"].Type != ChannelUnix {
			t.Fatalf("ssh channel = %+v", m.Daemons["agent"].Channels["ssh"])
		}
		got, err := m.ExpandExports("dev", "git", nil)
		if err != nil {
			t.Fatal(err)
		}
		if !sameStrings(got, []string{"config", "dev.gitconfig"}) {
			t.Fatalf("exports = %#v", got)
		}
		rules, err := m.ExpandStaticRules(map[string][]string{
			"hosts": {"github.com", "*.visualstudio.com", "git.example.com"},
		})
		if err != nil {
			t.Fatal(err)
		}
		wantRules := []string{"github.com:443", "*.visualstudio.com:443", "git.example.com:443"}
		if !sameStrings(rules, wantRules) {
			t.Fatalf("rules = %#v", rules)
		}
		if _, err := m.ExpandStaticRules(map[string][]string{"hosts": {"*"}}); err == nil {
			t.Fatal("bare star host accepted")
		}
	case "digitalocean.cvplugin.yaml":
		if m.Tools["doctl"].Version != ">=2.19 <3" {
			t.Fatalf("doctl = %+v", m.Tools["doctl"])
		}
		if !sameStrings(m.NetworkRules.Static, []string{"api.digitalocean.com:443"}) {
			t.Fatalf("rules = %#v", m.NetworkRules.Static)
		}
	case "linode.cvplugin.yaml":
		if m.Tools["linode-cli"].Version != ">=5.71 <6" {
			t.Fatalf("linode-cli = %+v", m.Tools["linode-cli"])
		}
		if !sameStrings(m.NetworkRules.Static, []string{"api.linode.com:443"}) {
			t.Fatalf("rules = %#v", m.NetworkRules.Static)
		}
	case "shell.cvplugin.yaml":
		if m.Tools["bash"].Version != ">=5.2 <6" {
			t.Fatalf("bash = %+v", m.Tools["bash"])
		}
		if m.Daemons["term"].Channels["terminal"].Type != ChannelUnix {
			t.Fatalf("terminal = %+v", m.Daemons["term"].Channels["terminal"])
		}
		if m.NetworkRules != nil {
			t.Fatalf("rules = %+v", m.NetworkRules)
		}
		rules, err := m.ExpandStaticRules(nil)
		if err != nil || len(rules) != 0 {
			t.Fatalf("static = %#v, %v", rules, err)
		}
	case "hello.cvplugin.yaml":
		if m.Path != "" || m.Repository != "github.com/acme/cv-hello" || m.Author != "Acme" {
			t.Fatalf("hello = %+v", m)
		}
		ch := m.Daemons["hellod"].Channels["api"]
		if ch.Type != ChannelTCP || !ch.TLS {
			t.Fatalf("api = %+v", ch)
		}
		if _, ok := m.Assets["hellod-linux-arm64"]; !ok {
			t.Fatalf("assets = %#v", m.Assets)
		}
		if err := m.CheckTag("plugins/hello/v0.1.0"); err == nil {
			t.Fatal("path tag accepted for a plugin with no path")
		}
	default:
		t.Fatalf("unchecked sample %s", name)
	}
}

func TestNilAndTooLarge(t *testing.T) {
	if _, err := Parse(nil); err == nil {
		t.Fatal("nil accepted")
	}
	var empty *Manifest
	if err := empty.Validate(); err == nil {
		t.Fatal("nil Validate")
	}
	if err := empty.CheckTag("v0.1.0"); err == nil {
		t.Fatal("nil CheckTag")
	}
	if _, err := empty.ExpandExports("prod", "hello", nil); err == nil {
		t.Fatal("nil ExpandExports")
	}
	if _, err := empty.ExpandStaticRules(nil); err == nil {
		t.Fatal("nil ExpandStaticRules")
	}
	big := make([]byte, maxManifestBytes+1)
	if _, err := Parse(big); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("size: %v", err)
	}
}

func TestTooDeep(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 20; i++ {
		b.WriteString(strings.Repeat("  ", i))
		b.WriteString("a:\n")
	}
	b.WriteString(strings.Repeat("  ", 20))
	b.WriteString("1\n")
	_, err := Parse([]byte(b.String()))
	if err == nil || !strings.Contains(err.Error(), "too deep") {
		t.Fatalf("depth: %v", err)
	}
}

type invalidCase struct {
	name string
	yaml string
	want []string
}

func TestInvalid(t *testing.T) {
	if len(invalidCases) < 25 {
		t.Fatalf("got %d invalid cases, want at least 25", len(invalidCases))
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil {
				t.Fatal("expected an error")
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q does not contain %q", err.Error(), want)
				}
			}
		})
	}
}

func TestUndeclaredVariableOnExpand(t *testing.T) {
	m := mustParse(t, base)
	_, err := m.ExpandExports("prod", "hello", map[string][]string{"nope": {"x"}})
	if err == nil || !strings.Contains(err.Error(), "not declared") {
		t.Fatalf("%v", err)
	}
}

func mustParse(t *testing.T, doc string) *Manifest {
	t.Helper()
	m, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, doc)
	}
	return m
}

func sameStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func samplesDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "docs", "rewrite", "samples", "manifests")
}

func idHead(extra string) string {
	return `manifest: 1
id: hello
name: Hello
version: "0.1.0"
protocol: cv.plugin.v1
author: Acme
repository: github.com/acme/cv-hello
` + extra
}

var invalidCases = []invalidCase{
	{name: "empty", yaml: "", want: []string{"empty"}},
	{name: "comments only", yaml: "# nothing\n", want: []string{"empty"}},
	{name: "multiple documents", yaml: "manifest: 1\n---\nmanifest: 1\n", want: []string{"multiple"}},
	{name: "anchor", yaml: "manifest: 1\nid: &a hello\n", want: []string{"anchor"}},
	{name: "alias", yaml: "manifest: 1\nid: &a hello\nname: *a\n", want: []string{"alias"}},
	{name: "explicit tag", yaml: "manifest: 1\nid: !!str hello\n", want: []string{"tag"}},
	{name: "merge key", yaml: "manifest: 1\n<<:\n  name: Hello\n", want: []string{"merge"}},
	{name: "unknown field", yaml: "manifest: 1\nextra: true\n", want: []string{"unknown field", "extra"}},
	{name: "unknown nested field", yaml: "daemons:\n  kubed:\n    channels:\n      kubectl:\n        type: tcp\n        purpose: local\n", want: []string{"unknown field", "daemons[kubed].channels[kubectl].purpose"}},
	{name: "manifest not 1", yaml: "manifest: 2\n", want: []string{"manifest must be 1"}},
	{name: "manifest string", yaml: "manifest: \"1\"\n", want: []string{"integer"}},
	{name: "id uppercase", yaml: "manifest: 1\nid: Hello\n", want: []string{"id"}},
	{name: "id dash", yaml: "manifest: 1\nid: -hello\n", want: []string{"id"}},
	{name: "protocol", yaml: "manifest: 1\nid: hello\nname: Hello\nversion: \"0.1.0\"\nprotocol: cv.plugin.v2\n", want: []string{"protocol"}},
	{name: "version prefix", yaml: "manifest: 1\nid: hello\nname: Hello\nversion: \"v0.1.0\"\n", want: []string{"version"}},
	{name: "version float", yaml: "manifest: 1\nid: hello\nname: Hello\nversion: 1.10\n", want: []string{"version"}},
	{name: "version missing", yaml: "manifest: 1\nid: hello\nname: Hello\n", want: []string{"version"}},
	{name: "author missing", yaml: "manifest: 1\nid: hello\nname: Hello\nversion: \"0.1.0\"\nprotocol: cv.plugin.v1\n", want: []string{"author"}},
	{name: "repository url", yaml: strings.Replace(base, "github.com/acme/cv-hello", "https://github.com/acme/cv-hello", 1), want: []string{"repository"}},
	{name: "repository extra path", yaml: strings.Replace(base, "github.com/acme/cv-hello", "github.com/acme/cv-hello/plugins", 1), want: []string{"repository"}},
	{name: "path dotdot", yaml: idHead("path: plugins/../secret\n"), want: []string{"path"}},
	{name: "path absolute", yaml: idHead("path: /plugins/hello\n"), want: []string{"path"}},
	{name: "export dotdot", yaml: idHead("exports: [\"../secret\"]\n"), want: []string{"export", ".."}},
	{name: "export absolute", yaml: idHead("exports: [\"/etc/passwd\"]\n"), want: []string{"export", "relative"}},
	{name: "export unknown placeholder", yaml: idHead("exports: [\"{{nope}}\"]\n"), want: []string{"nope", "placeholder"}},
	{name: "unclosed placeholder", yaml: idHead("exports: [\"pre/{{vault\"]\n"), want: []string{"placeholder"}},
	{name: "duplicate export", yaml: idHead("exports: [\"a\", \"a\"]\n"), want: []string{"duplicate export"}},
	{name: "channel udp", yaml: idHead("daemons:\n  web:\n    channels:\n      api:\n        type: udp\n"), want: []string{"tcp or unix"}},
	{name: "tls on unix", yaml: idHead("daemons:\n  web:\n    channels:\n      ssh:\n        type: unix\n        tls: true\n"), want: []string{"tls"}},
	{name: "bare star", yaml: idHead("networkRules:\n  static: [\"*:443\"]\n"), want: []string{"bare"}},
	{name: "wildcard tld", yaml: idHead("networkRules:\n  static: [\"*.com:443\"]\n"), want: []string{"top-level domain"}},
	{name: "single label tld", yaml: idHead("networkRules:\n  static: [\"com:443\"]\n"), want: []string{"top-level domain"}},
	{name: "ip host", yaml: idHead("networkRules:\n  static: [\"127.0.0.1:443\"]\n"), want: []string{"IP address"}},
	{name: "port zero", yaml: idHead("networkRules:\n  static: [\"example.com:0\"]\n"), want: []string{"port"}},
	{name: "missing port", yaml: idHead("networkRules:\n  static: [\"example.com\"]\n"), want: []string{"host:port"}},
	{name: "bad digest", yaml: strings.Replace(base, hex64, "zzzz", 1), want: []string{"64 hex"}},
	{name: "digest without prefix", yaml: strings.Replace(base, "sha256:"+hex64, hex64, 1), want: []string{"sha256:"}},
	{name: "missing plugin.wasm", yaml: idHead("assets:\n  icon.png: \"sha256:" + hex64 + "\"\n"), want: []string{"plugin.wasm"}},
	{name: "daemon missing asset", yaml: idHead("daemons:\n  web: {}\nassets:\n  plugin.wasm: \"sha256:" + hex64 + "\"\n"), want: []string{"web-linux-amd64"}},
	{name: "undeclared daemon asset", yaml: idHead("assets:\n  plugin.wasm: \"sha256:" + hex64 + "\"\n  web-linux-arm64: \"sha256:" + hex64 + "\"\n"), want: []string{"not declared"}},
	{name: "duplicate key", yaml: "manifest: 1\nid: hello\nid: world\n", want: []string{"duplicate key"}},
	{name: "bad tool range", yaml: idHead("tools:\n  kubectl: \"*\"\n"), want: []string{"version"}},
	{name: "tool not a string", yaml: idHead("tools:\n  kubectl: 1\n"), want: []string{"string"}},
	{name: "tools list", yaml: "manifest: 1\ntools: [kubectl]\n", want: []string{"list"}},
	{name: "url without sha256", yaml: idHead("tools:\n  oldtool:\n    version: \"3.4.1\"\n    url: \"https://example.com/oldtool\"\n"), want: []string{"sha256"}},
	{name: "http url", yaml: idHead("tools:\n  oldtool:\n    version: \"3.4.1\"\n    url: \"http://example.com/oldtool\"\n    sha256: \"" + hex64 + "\"\n"), want: []string{"https"}},
	{name: "from and url", yaml: idHead("tools:\n  oldtool:\n    version: \"3.4.1\"\n    from: \"github:acme/oldtool\"\n    url: \"https://example.com/oldtool\"\n    sha256: \"" + hex64 + "\"\n"), want: []string{"not both"}},
	{name: "range with pin", yaml: idHead("tools:\n  oldtool:\n    version: \">=1.0.0\"\n    url: \"https://example.com/oldtool\"\n    sha256: \"" + hex64 + "\"\n"), want: []string{"exact version"}},
	{name: "suggest", yaml: idHead("tools:\n  oldtool:\n    version: \"1.0.0\"\n    suggest: Nope\n"), want: []string{"suggest"}},
	{name: "variable type", yaml: idHead("variables:\n  region:\n    description: Region\n    type: file\n    custom: true\n"), want: []string{"type"}},
	{name: "pattern on host", yaml: idHead("variables:\n  hosts:\n    description: Hosts\n    type: host\n    custom: true\n    pattern: \".*\"\n"), want: []string{"pattern"}},
	{name: "choice star", yaml: idHead("variables:\n  hosts:\n    description: Hosts\n    type: host\n    choices: [\"*\"]\n"), want: []string{"bare"}},
	{name: "bad pattern", yaml: idHead("variables:\n  label:\n    description: Label\n    type: text\n    custom: true\n    pattern: \"(\"\n"), want: []string{"pattern"}},
	{name: "reserved variable", yaml: idHead("variables:\n  vault:\n    description: Vault\n    type: text\n    custom: true\n"), want: []string{"reserved"}},
	{name: "description multiline", yaml: idHead("description: |\n  two\n  lines\n"), want: []string{"single line"}},
	{name: "license expression", yaml: idHead("license: Apache 2.0\n"), want: []string{"license"}},
	{name: "localhost is a host but bare tld is not", yaml: idHead("networkRules:\n  static: [\"*.io:443\"]\n"), want: []string{"top-level domain"}},
}

func TestMinApp(t *testing.T) {
	m := mustParse(t, base)
	if m.MinApp != "" {
		t.Fatalf("minApp = %q, want empty", m.MinApp)
	}
	withMin := strings.Replace(base, "protocol:", "minApp: \"0.9.0\"\nprotocol:", 1)
	m = mustParse(t, withMin)
	if m.MinApp != "0.9.0" {
		t.Fatalf("minApp = %q", m.MinApp)
	}
	for _, bad := range []string{`"v0.9.0"`, `"0.9"`, `"latest"`, `0.9`, `""`} {
		doc := strings.Replace(base, "protocol:", "minApp: "+bad+"\nprotocol:", 1)
		_, err := Parse([]byte(doc))
		if bad == `""` {
			// An empty string is the same as leaving the field out.
			if err != nil {
				t.Fatalf("minApp %s: %v", bad, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("minApp %s accepted", bad)
		}
	}
}
