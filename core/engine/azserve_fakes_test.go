//go:build fakes && !windows

package engine_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// azSwitchSource is a plugin with Azure CLI's switch. Like the real one it
// writes its files only when they differ from what it wrote last, and reads
// the switch at start, when its tab opens and at a daemon's note. "wait" is
// busy until the prompt it opens is answered, "wait-write" then writes the
// files as if the switch were on, and "spin" never returns.
const azSwitchSource = `//go:build wasip1

package main

import (
	"encoding/base64"
	"encoding/json"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

var turns int

func call(method string, params any) json.RawMessage {
	req, _ := protocol.NewRequest(protocol.NumberID(1), method, params)
	b, _ := json.Marshal(req)
	mem := pdk.AllocateBytes(b)
	out := cvHost(mem.Offset())
	if out == 0 {
		return nil
	}
	found := pdk.FindMemory(out)
	msg, err := protocol.Decode(found.ReadBytes())
	if err != nil {
		return nil
	}
	resp, err := msg.Response()
	if err != nil || resp.Error != nil {
		return nil
	}
	return resp.Result
}

func hookup(op string) {
	var st struct {
		State string ` + "`json:\"state\"`" + `
	}
	_ = json.Unmarshal(call("macHookup", map[string]string{"op": op}), &st)
	write(st.State)
}

func write(state string) {
	if state == "" || string(pdk.GetVar("written")) == state {
		return
	}
	vault := string(pdk.GetVar("vault"))
	for _, f := range [][2]string{{"cache", "placeholder of " + vault}, {"proxy", string(pdk.GetVar("addr"))}} {
		body := ""
		if state == "on" {
			body = f[1]
		}
		call(protocol.MethodExport, protocol.ExportParams{
			Name: "az/" + vault + "/" + f[0], ContentBase64: base64.StdEncoding.EncodeToString([]byte(body)),
		})
	}
	pdk.SetVar("written", []byte(state))
}

//go:wasmexport start
func start() int32 {
	var params protocol.StartParams
	_ = pdk.InputJSON(&params)
	pdk.SetVar("vault", []byte(params.Vault))
	pdk.SetVar("addr", []byte(params.Channels["api"].Address))
	hookup("get")
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport stop
func stop() int32 {
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport ui
func ui() int32 {
	var ev protocol.UIParams
	_ = pdk.InputJSON(&ev)
	switch {
	case ev.Kind == protocol.UIToggle && ev.On != nil && *ev.On:
		hookup("on")
	case ev.Kind == protocol.UIToggle:
		hookup("off")
	case ev.Kind == protocol.UIClick && ev.ID == "spin":
		for {
			turns++
		}
	case ev.Kind == protocol.UIClick:
		call("askSecret", map[string]string{"daemon": "hellod", "channel": "api", "reason": "x", "label": "x"})
		if ev.ID == "wait-write" {
			pdk.SetVar("written", nil)
			write("on")
		}
	default:
		hookup("get")
	}
	_ = pdk.OutputJSON(map[string]any{
		"stack": []any{map[string]any{"status": map[string]any{"level": "ready", "text": "ready"}}},
	})
	return 0
}

//go:wasmexport merge
func merge() int32 {
	_ = pdk.OutputJSON(map[string]string{"contentBase64": ""})
	return 0
}
`

// gatePrompt keeps a plugin busy: its prompt stays open until open is read.
type gatePrompt struct {
	*promptfake.Prompter
	asked chan struct{}
	open  chan struct{}
}

func (p *gatePrompt) AskSecret(ctx context.Context, _ prompt.Request) ([]byte, error) {
	p.asked <- struct{}{}
	select {
	case <-p.open:
	case <-ctx.Done():
	}
	return nil, prompt.ErrCancelled
}

type azSwitchHarness struct {
	*harness
	gate *gatePrompt
	home string
	dist string
}

func newAZSwitch(t *testing.T) *azSwitchHarness {
	t.Helper()
	a := &azSwitchHarness{gate: &gatePrompt{asked: make(chan struct{}, 1), open: make(chan struct{})}, home: t.TempDir()}
	t.Setenv("HOME", a.home)
	helper := filepath.Join(t.TempDir(), "cv")
	if err := os.WriteFile(helper, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	a.harness = newHarness(t, func(cfg *engine.Config) {
		a.gate.Prompter = cfg.Prompt.(*promptfake.Prompter)
		cfg.Prompt = a.gate
		cfg.Helper = helper
		daemon := cfg.DaemonFile
		cfg.DaemonFile = func(plugin, name, installed string) (string, error) {
			if name == "hellod" {
				return hellodBin, nil
			}
			return daemon(plugin, name, installed)
		}
	})
	dist := buildWasmPluginSrc(t, "azure-cli", "plugins/azure-cli", []string{"az/{{vault}}/cache", "az/{{vault}}/proxy"},
		map[string][]string{"hellod": {"api"}}, azSwitchSource)
	a.dist = rewriteManifest(t, dist, func(s string) string {
		return strings.Replace(s, "type: unix", "type: tcp", 1)
	})
	a.setup()
	return a
}

// addVault makes an open vault with the plugin.
func (a *azSwitchHarness) addVault(vault string) {
	a.t.Helper()
	ctx := context.Background()
	a.approve(1)
	if _, err := a.eng.CreateVault(ctx, vault, vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		a.t.Fatal(err)
	}
	a.approve(1)
	if err := a.eng.Unlock(ctx, vault, "unlock "+vault, 0); err != nil {
		a.t.Fatal(err)
	}
	a.install(vault, "azure-cli", a.dist)
}

func (a *azSwitchHarness) install(vault, id, dist string) {
	a.t.Helper()
	ctx := context.Background()
	plan, err := a.eng.Plan(ctx, installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/" + id},
		Folder: &releases.LocalFolder{Dir: dist},
	}, vault, nil)
	if err != nil {
		a.t.Fatal(err)
	}
	a.approve(1)
	if err := a.eng.Install(ctx, plan, installer.Choices{}, ""); err != nil {
		a.t.Fatal(err)
	}
}

func (a *azSwitchHarness) toggle(vault string, on bool) {
	a.t.Helper()
	if on {
		a.approve(1)
	}
	start := time.Now()
	if _, err := a.eng.PluginEvent(context.Background(), vault, "azure-cli", protocol.UIParams{Kind: protocol.UIToggle, ID: "az", On: &on}); err != nil {
		a.t.Fatal(err)
	}
	if took := time.Since(start); took > 5*time.Second {
		a.t.Fatalf("the tab waited %s", took)
	}
}

func (a *azSwitchHarness) click(vault, id string) {
	_, _ = a.eng.PluginEvent(context.Background(), vault, "azure-cli", protocol.UIParams{Kind: protocol.UIClick, ID: id})
}

func (a *azSwitchHarness) exported(vault string) string {
	dir := filepath.Join(a.root, "exports", "azure-cli", "az", vault)
	cache, _ := os.ReadFile(filepath.Join(dir, "cache"))
	proxy, _ := os.ReadFile(filepath.Join(dir, "proxy"))
	return string(cache) + string(proxy)
}

// served reports whether the vault answers on its az channel.
func (a *azSwitchHarness) served(vault string) bool {
	port, err := os.ReadFile(filepath.Join(a.root, "channels", vault, "azure-cli", "api", "port"))
	if err != nil {
		a.t.Fatal(err)
	}
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Get("http://127.0.0.1:" + strings.TrimSpace(string(port)) + "/ping")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

func (a *azSwitchHarness) isOn(vault string) bool {
	return strings.Contains(a.exported(vault), "placeholder of "+vault+"127.0.0.1:") && a.served(vault)
}

func (a *azSwitchHarness) isOff(vault string) bool {
	return a.exported(vault) == "" && !a.served(vault)
}

// Each vault has its own switch: changed in one vault's tab, the other stays
// what it was.
func TestAZSwitchIsPerVault(t *testing.T) {
	a := newAZSwitch(t)
	a.addVault("prod")
	a.addVault("dev")
	on := func(vault string) {
		t.Helper()
		if !within(10*time.Second, func() bool { return a.isOn(vault) }) {
			t.Fatalf("on: %s has %q, served %v", vault, a.exported(vault), a.served(vault))
		}
	}
	a.toggle("prod", true)
	on("prod")
	if a.exported("dev") != "" {
		t.Fatalf("on in prod: dev has %q", a.exported("dev"))
	}
	a.toggle("dev", true)
	on("dev")
	for range 2 {
		a.toggle("prod", false)
		if !a.isOff("prod") || !a.isOn("dev") {
			t.Fatalf("off in prod: prod has %q, dev %q", a.exported("prod"), a.exported("dev"))
		}
		a.toggle("prod", true)
		on("prod")
	}
}

// Off does not wait on another vault's plugin and does not depend on the
// plugin: what it writes afterwards, as if the switch were still on, is empty.
func TestAZSwitchOffHoldsWithABusyPlugin(t *testing.T) {
	old := engine.PluginCallLimit
	engine.PluginCallLimit = 5 * time.Second
	defer func() { engine.PluginCallLimit = old }()
	a := newAZSwitch(t)
	a.addVault("prod")
	a.addVault("dev")
	a.toggle("prod", true)
	a.toggle("dev", true)

	go a.click("dev", "spin")
	time.Sleep(200 * time.Millisecond)
	a.toggle("prod", false)
	if !a.isOff("prod") {
		t.Fatalf("off with dev hung: prod has %q, served %v", a.exported("prod"), a.served("prod"))
	}
	done := make(chan struct{})
	go func() { a.click("prod", "wait-write"); close(done) }()
	<-a.gate.asked
	a.gate.open <- struct{}{}
	<-done
	if !a.isOff("prod") {
		t.Fatalf("prod wrote its files after off: %q, served %v", a.exported("prod"), a.served("prod"))
	}
}

// When Azure CLI or Kubernetes leaves a vault, by Remove or because the
// vault is destroyed, what the app made for that vault goes too, and with
// the last vault their switches go off. The person's own files are what
// they were.
func TestSwitchesGoOffWithTheLastVault(t *testing.T) {
	ctx := context.Background()
	for name, leave := range map[string]func(a *azSwitchHarness, vault string) error{
		"remove": func(a *azSwitchHarness, vault string) error {
			for _, id := range []string{"azure-cli", "kubernetes"} {
				a.approve(1)
				if err := a.eng.Remove(ctx, vault, id, ""); err != nil {
					return err
				}
			}
			return nil
		},
		"destroy": func(a *azSwitchHarness, vault string) error {
			a.approve(1)
			return a.eng.Destroy(ctx, vault, "")
		},
		"destroy all": nil,
	} {
		t.Run(name, func(t *testing.T) {
			a := newAZSwitch(t)
			own := map[string]string{
				filepath.Join(a.home, ".zshrc"):               "export A=1\n",
				filepath.Join(a.home, ".kube", "config"):      "current-context: mine\n",
				filepath.Join(a.home, ".azure", "config"):     "[core]\n",
				filepath.Join(a.root, "az-mac-notes", "file"): "mine\n",
			}
			for path, body := range own {
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			kube := buildWasmPlugin(t, "kubernetes", "plugins/kubernetes", []string{"kube/config", "kube/{{vault}}.config"},
				map[string][]string{"hellod": {"api"}}, "", "", "", "")
			for _, v := range []string{"prod", "dev"} {
				a.addVault(v)
				a.install(v, "kubernetes", kube)
				if err := os.MkdirAll(filepath.Join(a.root, "az-mac", v), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for _, v := range []string{"prod", "dev"} {
				a.toggle(v, true)
				a.approve(1)
				if got := a.eng.MacHookup(v, "kubernetes", "on"); !strings.Contains(got, `"state":"on"`) {
					t.Fatalf("kubernetes: %s", got)
				}
			}
			there := func(path string) bool { _, err := os.Lstat(path); return err == nil }
			link := filepath.Join(a.root, "bin", "az")
			if !there(link) {
				t.Fatal("az is not on")
			}

			if leave == nil {
				a.approve(1)
				if err := a.eng.DestroyAll(ctx, ""); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := leave(a, "prod"); err != nil {
					t.Fatal(err)
				}
				if there(filepath.Join(a.root, "az-mac", "prod")) || !there(filepath.Join(a.root, "az-mac", "dev")) {
					t.Error("not exactly prod's az folder went")
				}
				if raw, _ := os.ReadFile(filepath.Join(a.home, ".zshrc")); !there(link) || !strings.Contains(string(raw), "export PATH=") {
					t.Error("az went off while dev has it")
				}
				if got := a.eng.MacHookup("dev", "kubernetes", "get"); !strings.Contains(got, `"state":"on"`) {
					t.Errorf("kubectl went off while dev has it: %s", got)
				}
				if err := leave(a, "dev"); err != nil {
					t.Fatal(err)
				}
			}
			for _, path := range []string{link, filepath.Join(a.root, "az-mac"), filepath.Join(a.root, "switches", "azure-cli", "prod.json"), filepath.Join(a.root, "switches", "kubernetes", "dev.json"), filepath.Join(a.home, ".kube", "config.credential-vault-original")} {
				if there(path) {
					t.Errorf("%s is still there", path)
				}
			}
			for path, body := range own {
				if raw, err := os.ReadFile(path); err != nil || string(raw) != body {
					t.Errorf("%s holds %q (%v), want %q", path, raw, err, body)
				}
				if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
					t.Errorf("%s is not the person's file", path)
				}
			}
		})
	}
}

// After the update a vault that az, kubectl or git used stays used, one they
// did not use stays out, and a vault made later starts off.
func TestSwitchesCarryOver(t *testing.T) {
	a := newAZSwitch(t)
	a.addVault("prod")
	a.addVault("dev")
	kube := buildWasmPlugin(t, "kubernetes", "plugins/kubernetes", []string{"kube/config", "kube/{{vault}}.config"},
		map[string][]string{"hellod": {"api"}}, "", "", "", "")
	shared := filepath.Join(a.root, "exports", "kubernetes", "kube", "config")
	for v, mark := range map[string]string{"prod": "locked", "dev": "off"} {
		a.install(v, "kubernetes", kube)
		own := filepath.Join(filepath.Dir(shared), v+".config")
		if err := os.MkdirAll(filepath.Dir(own), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(own, []byte("# cv-shared: "+mark+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(a.home, ".kube", "config")
	before := func(sealed bool) {
		t.Helper()
		_ = os.Remove(link)
		_ = os.RemoveAll(filepath.Join(a.root, "kube-hookup"))
		if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(shared, link); err != nil {
			t.Fatal(err)
		}
		if err := a.eng.AsBeforePerVault(sealed); err != nil {
			t.Fatal(err)
		}
	}
	legacy := filepath.Join(a.root, "az-terminal.json")
	before(false)
	if a.eng.SwitchOn("azure-cli", "prod") || a.eng.SwitchOn("azure-cli", "dev") {
		t.Fatal("a record the app did not write was carried over")
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatal("Trust changed files has nothing left to trust")
	}
	before(true)
	asked := len(a.bio.Requests())
	if !a.eng.SwitchOn("azure-cli", "prod") || !a.eng.SwitchOn("azure-cli", "dev") {
		t.Fatal("az was on for both vaults and is not now")
	}
	if !a.eng.SwitchOn("kubernetes", "prod") || a.eng.SwitchOn("kubernetes", "dev") {
		t.Fatal("kubectl used prod, and dev was left out")
	}
	if _, err := os.Stat(legacy); err == nil {
		t.Fatal("the earlier record stayed")
	}
	a.eng.Follow()
	if to, err := os.Readlink(link); err != nil || to != filepath.Join(a.root, "kube-hookup", "config") {
		t.Fatalf("~/.kube/config leads to %q %v", to, err)
	}
	if len(a.bio.Requests()) != asked {
		t.Fatal("the person was asked")
	}
	a.addVault("lab")
	if a.eng.SwitchOn("azure-cli", "lab") {
		t.Fatal("a new vault is on")
	}
}

// A record kept from a destroyed vault switches nothing on in a later vault of
// the same name.
func TestSwitchOfAnEarlierVault(t *testing.T) {
	a := newAZSwitch(t)
	a.addVault("prod")
	a.toggle("prod", true)
	file := filepath.Join(a.root, "switches", "azure-cli", "prod.json")
	kept, err := os.ReadFile(file)
	if err != nil || !a.eng.SwitchOn("azure-cli", "prod") {
		t.Fatalf("not on: %v", err)
	}
	a.approve(1)
	if err := a.eng.Destroy(context.Background(), "prod", ""); err != nil {
		t.Fatal(err)
	}
	a.approve(1)
	if _, err := a.eng.CreateVault(context.Background(), "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, kept, 0o600); err != nil {
		t.Fatal(err)
	}
	if a.eng.SwitchOn("azure-cli", "prod") {
		t.Fatal("the earlier vault's record is on in the new one")
	}
}

// The order is the one vaults are listed in, and it lasts.
func TestSetVaultOrder(t *testing.T) {
	a := newAZSwitch(t)
	for _, v := range []string{"prod", "dev", "lab"} {
		a.addVault(v)
	}
	list := func() string {
		t.Helper()
		vs, err := a.eng.ListVaults()
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, v := range vs {
			names = append(names, v.Name)
		}
		return strings.Join(names, " ")
	}
	if got := list(); got != "dev lab prod" {
		t.Fatalf("before any order: %s", got)
	}
	ctx := context.Background()
	asked := len(a.bio.Requests())
	if err := a.eng.SetVaultOrder(ctx, []string{"prod", "gone", "lab"}); err != nil {
		t.Fatal(err)
	}
	if got := list(); got != "prod lab dev" || len(a.bio.Requests()) != asked {
		t.Fatalf("after: %s, asked %d more", got, len(a.bio.Requests())-asked)
	}
	if err := a.eng.SetVaultOrder(ctx, []string{"prod", "prod"}); err == nil {
		t.Fatal("a vault twice was taken")
	}
	a.approve(1)
	if err := a.eng.Destroy(ctx, "prod", ""); err != nil {
		t.Fatal(err)
	}
	if got := list(); got != "lab dev" {
		t.Fatalf("after prod went: %s", got)
	}
}
