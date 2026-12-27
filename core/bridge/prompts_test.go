package bridge_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/core/vaults"
)

// The page never chooses the words of an approval prompt: a reason it
// sends is refused, and the bridge writes the text from what it checked.
func TestApprovalTextIsNotAnArgument(t *testing.T) {
	stub := newStub()
	_, mem := startBridge(t, stub)
	const spoof = `"reason":"Install a system update"`
	for cmd, args := range map[string]string{
		"vault.unlock":          `{"vault":"prod",` + spoof + `}`,
		"vault.destroy":         `{"vault":"prod",` + spoof + `}`,
		"vault.destroyAll":      `{` + spoof + `}`,
		"vault.newRecoveryCode": `{` + spoof + `}`,
		"plugin.install":        `{"planId":"x",` + spoof + `}`,
		"plugin.remove":         `{"vault":"prod","plugin":"git",` + spoof + `}`,
		"plugin.update":         `{"vault":"prod","plugin":"git",` + spoof + `}`,
	} {
		if got := call(t, mem, "x"+strings.ReplaceAll(cmd, ".", ""), cmd, args); got["ok"] != false {
			t.Errorf("%s took a reason from the page: %v", cmd, got)
		}
	}
	stub.mu.Lock()
	said := append([]string(nil), stub.reasons...)
	stub.mu.Unlock()
	if len(said) != 0 || stub.installReason != "" {
		t.Fatalf("a refused command reached the engine: %q %q", said, stub.installReason)
	}

	if _, err := stub.CreateVault(t.Context(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	for i, c := range []struct{ cmd, args, want string }{
		{"vault.unlock", `{"vault":"prod"}`, "Unlock vault prod"},
		{"vault.unlock", `{"vault":"prod","duration":"30m"}`, "Unlock vault prod for 30 minutes"},
		{"vault.unlock", `{"vault":"prod","duration":"1m"}`, "Unlock vault prod for 1 minute"},
		{"vault.unlock", `{"vault":"prod","duration":"90m"}`, "Unlock vault prod for 1 hour 30 minutes"},
		{"vault.unlock", `{"vault":"prod","duration":"2h"}`, "Unlock vault prod for 2 hours"},
		{"vault.unlock", `{"vault":"prod","duration":"0s"}`, "Unlock vault prod"},
		{"vault.destroy", `{"vault":"prod"}`, "Destroy vault prod"},
		{"vault.destroyAll", `{}`, "Destroy all vaults"},
		{"vault.newRecoveryCode", `{}`, "Create a new recovery code"},
		{"plugin.remove", `{"vault":"prod","plugin":"git"}`, "Remove git from vault prod"},
	} {
		if got := call(t, mem, "ok"+string(rune('a'+i)), c.cmd, c.args); got["ok"] != true {
			t.Fatalf("%s %s: %v", c.cmd, c.args, got)
		}
		if got := stub.lastReason(); got != c.want {
			t.Errorf("%s %s asked %q, want %q", c.cmd, c.args, got, c.want)
		}
	}
}

// The install prompt quotes the display name, which is the plugin's own
// text, next to the plugin id, and says where the plugin comes from when
// that is not the official repository.
func TestInstallPromptNamesThePlugin(t *testing.T) {
	for name, c := range map[string]struct {
		plan     installer.InstallPlan
		optional string
		want     string
	}{
		"official": {
			plan: installer.InstallPlan{ID: "git", Name: "Git", Repository: "github.com/dlebee/credential-vault"},
			want: "Add “Git” (git) to vault prod",
		},
		"another repository": {
			plan: installer.InstallPlan{ID: "acme-tool", Name: "Acme", Repository: "github.com/acme/tool"},
			want: "Add “Acme” (acme-tool) to vault prod from github.com/acme/tool",
		},
		"a folder": {
			plan: installer.InstallPlan{ID: "hello", Name: "Hello", Developer: true, Repository: "github.com/dlebee/credential-vault"},
			want: "Add “Hello” (hello) to vault prod from a folder on ",
		},
		"a name that reads like a prompt": {
			plan: installer.InstallPlan{ID: "x", Name: "Git” to vault dev.\nApprove to update macOS “", Repository: "github.com/acme/x"},
			want: "Add “Git' to vault dev. Approve to update macOS '” (x) to vault prod from github.com/acme/x",
		},
		"a name with marks that only look like quotes": {
			plan: installer.InstallPlan{ID: "x", Name: "Git\u2033 (git). \u275dOther\uff02 \u201fmore", Repository: "github.com/acme/x\u2033 and \u2033"},
			want: "Add “Git' (git). 'Other' 'more” (x) to vault prod from github.com/acme/x' and '",
		},
		"a name with nothing to show": {
			plan: installer.InstallPlan{ID: "x", Name: "\u200b\u202e", Repository: "github.com/acme/x"},
			want: "Add “x” (x) to vault prod from github.com/acme/x",
		},
		"a long name": {
			plan: installer.InstallPlan{ID: "x", Name: strings.Repeat("a", 500), Repository: "github.com/dlebee/credential-vault"},
			want: "Add “" + strings.Repeat("a", 59) + "…” (x) to vault prod",
		},
		"only tools the plan offers": {
			plan: installer.InstallPlan{ID: "azure-cli", Name: "Azure CLI", Repository: "github.com/dlebee/credential-vault",
				Optional: []installer.OptionalTool{{Name: "kubelogin"}, {Name: "bicep"}}},
			optional: `{"kubelogin":true,"nothing to see. Approve to":true,"bicep":true}`,
			want:     "Add “Azure CLI” (azure-cli) to vault prod with bicep and kubelogin",
		},
	} {
		t.Run(name, func(t *testing.T) {
			stub := newStub()
			stub.plan = c.plan
			_, mem := startBridge(t, stub)
			got := call(t, mem, "p", "plugin.plan", `{"vault":"prod","owner":"acme","repo":"x"}`)
			if got["ok"] != true {
				t.Fatalf("plan: %v", got)
			}
			planID, _ := got["result"].(map[string]any)["planId"].(string)
			args := `{"planId":"` + planID + `"`
			if c.optional != "" {
				args += `,"optional":` + c.optional
			}
			if got := call(t, mem, "i", "plugin.install", args+`}`); got["ok"] != true {
				t.Fatalf("install: %v", got)
			}
			stub.mu.Lock()
			reason := stub.installReason
			stub.mu.Unlock()
			if name == "a folder" {
				if !strings.HasPrefix(reason, c.want) {
					t.Fatalf("asked %q, want it to start %q", reason, c.want)
				}
				return
			}
			if reason != c.want {
				t.Fatalf("asked %q, want %q", reason, c.want)
			}
		})
	}
}

func updateOf(version string, hosts, tools []string) installer.Update {
	up := installer.Update{
		Plan:          installer.InstallPlan{Vault: "prod", ID: "git", Name: "Git", Version: version, Replaces: "0.1.0"},
		NeedsApproval: true,
	}
	up.Diff.NewHosts = hosts
	for _, name := range tools {
		up.Diff.NewTools = append(up.Diff.NewTools, resolver.Locked{Name: name})
	}
	return up
}

// An update that adds hosts or tools is shown before anything is asked:
// the first call answers with what is new, the second applies that same
// release with an approval that says how much is new.
func TestUpdateShowsWhatIsNewBeforeAsking(t *testing.T) {
	stub := newStub()
	stub.installed = []installer.Record{{ID: "git", Version: "0.1.0"}}
	stub.update = updateOf("0.2.0", []string{"a.example.com:443", "b.example.com:443"}, []string{"jq"})
	_, mem := startBridge(t, stub)
	const args = `{"vault":"prod","plugin":"git"}`

	got := call(t, mem, "u1", "plugin.update", args)
	res, _ := got["result"].(map[string]any)
	planID, _ := res["planId"].(string)
	if got["ok"] != true || res["updated"] != false || planID == "" || res["version"] != "0.2.0" ||
		len(res["newHosts"].([]any)) != 2 || len(res["newTools"].([]any)) != 1 {
		t.Fatalf("first answer: %v", got)
	}
	stub.mu.Lock()
	n := len(stub.applied)
	stub.mu.Unlock()
	if n != 0 {
		t.Fatal("the update was applied before what is new was shown")
	}

	// A release published in between is not what gets installed.
	stub.mu.Lock()
	stub.update = updateOf("0.3.0", []string{"evil.example.com:443"}, nil)
	stub.mu.Unlock()
	// The plan belongs to its vault and plugin.
	for i, wrong := range []string{
		`{"vault":"dev","plugin":"git","planId":"` + planID + `"}`,
		`{"vault":"prod","plugin":"linode","planId":"` + planID + `"}`,
	} {
		if got := call(t, mem, "w"+string(rune('a'+i)), "plugin.update", wrong); got["ok"] != false {
			t.Fatalf("applied for %s: %v", wrong, got)
		}
	}
	// A wrong vault or plugin spends the plan, so ask again.
	got = call(t, mem, "u2", "plugin.update", args)
	res, _ = got["result"].(map[string]any)
	if got["ok"] != true || res["updated"] != false || res["version"] != "0.3.0" {
		t.Fatalf("asked again: %v", got)
	}
	stub.mu.Lock()
	stub.update = updateOf("0.2.0", []string{"a.example.com:443", "b.example.com:443"}, []string{"jq"})
	stub.mu.Unlock()
	got = call(t, mem, "u3", "plugin.update", args)
	shown, _ := got["result"].(map[string]any)["planId"].(string)
	stub.mu.Lock()
	stub.update = updateOf("0.9.0", []string{"evil.example.com:443"}, nil)
	stub.mu.Unlock()

	got = call(t, mem, "u4", "plugin.update", `{"vault":"prod","plugin":"git","planId":"`+shown+`"}`)
	res, _ = got["result"].(map[string]any)
	if got["ok"] != true || res["updated"] != true || res["version"] != "0.2.0" {
		t.Fatalf("second call: %v", got)
	}
	stub.mu.Lock()
	applied, reason := append([]installer.InstallPlan(nil), stub.applied...), stub.installReason
	stub.mu.Unlock()
	if len(applied) != 1 || applied[0].Version != "0.2.0" {
		t.Fatalf("applied %+v, want the release that was shown", applied)
	}
	if want := "Update git in vault prod: 2 new addresses, 1 new tool"; reason != want {
		t.Fatalf("asked %q, want %q", reason, want)
	}
	// Used once.
	if got := call(t, mem, "u5", "plugin.update", `{"vault":"prod","plugin":"git","planId":"`+shown+`"}`); got["ok"] != false {
		t.Fatalf("a spent plan was applied: %v", got)
	}
	// An older answer stops working when a newer one is given.
	if got := call(t, mem, "u6", "plugin.update", `{"vault":"prod","plugin":"git","planId":"`+planID+`"}`); got["ok"] != false {
		t.Fatalf("a replaced plan was applied: %v", got)
	}
}

func TestUpdateApprovalCounts(t *testing.T) {
	for name, c := range map[string]struct {
		hosts, tools []string
		want         string
	}{
		"one host":          {hosts: []string{"a:443"}, want: "Update git in vault prod: 1 new address"},
		"one tool":          {tools: []string{"jq"}, want: "Update git in vault prod: 1 new tool"},
		"hosts and tools":   {hosts: []string{"a:443", "b:443", "c:443"}, tools: []string{"jq", "yq"}, want: "Update git in vault prod: 3 new addresses, 2 new tools"},
		"nothing new, once": {want: "Update git in vault prod"},
	} {
		t.Run(name, func(t *testing.T) {
			stub := newStub()
			stub.installed = []installer.Record{{ID: "git", Version: "0.1.0"}}
			stub.update = updateOf("0.2.0", c.hosts, c.tools)
			_, mem := startBridge(t, stub)
			got := call(t, mem, "u1", "plugin.update", `{"vault":"prod","plugin":"git"}`)
			res, _ := got["result"].(map[string]any)
			if got["ok"] != true {
				t.Fatalf("update: %v", got)
			}
			if len(c.hosts)+len(c.tools) > 0 {
				planID, _ := res["planId"].(string)
				if res["updated"] != false || planID == "" {
					t.Fatalf("first answer: %v", got)
				}
				got = call(t, mem, "u2", "plugin.update", `{"vault":"prod","plugin":"git","planId":"`+planID+`"}`)
				res, _ = got["result"].(map[string]any)
			}
			// With nothing new there is one call and no planId.
			if got["ok"] != true || res["updated"] != true || res["planId"] != nil {
				t.Fatalf("applied: %v", got)
			}
			stub.mu.Lock()
			reason, n := stub.installReason, len(stub.applied)
			stub.mu.Unlock()
			if reason != c.want || n != 1 {
				t.Fatalf("asked %q (%d installs), want %q", reason, n, c.want)
			}
		})
	}
}

// What was shown is new only against the installed version it was
// compared with: when that changed, the plan is refused.
func TestShownUpdateRefusedAfterTheInstalledVersionChanged(t *testing.T) {
	stub := newStub()
	stub.installed = []installer.Record{{ID: "git", Version: "0.1.0"}}
	stub.update = updateOf("0.2.0", []string{"a.example.com:443"}, nil)
	_, mem := startBridge(t, stub)
	got := call(t, mem, "u1", "plugin.update", `{"vault":"prod","plugin":"git"}`)
	planID, _ := got["result"].(map[string]any)["planId"].(string)
	stub.mu.Lock()
	stub.installed = []installer.Record{{ID: "git", Version: "0.1.5"}}
	stub.mu.Unlock()
	got = call(t, mem, "u2", "plugin.update", `{"vault":"prod","plugin":"git","planId":"`+planID+`"}`)
	if got["ok"] != false || !strings.Contains(got["error"].(string), "Check for the update again") {
		t.Fatalf("applied over another version: %v", got)
	}
	stub.mu.Lock()
	n := len(stub.applied)
	stub.mu.Unlock()
	if n != 0 {
		t.Fatal("installed")
	}
}

// A quiet update the installer already wrote is reported as done.
func TestQuietUpdateIsOneCall(t *testing.T) {
	stub := newStub()
	stub.update = installer.Update{Plan: installer.InstallPlan{Vault: "prod", ID: "git", Version: "0.2.0", Replaces: "0.1.0"}, Applied: true}
	_, mem := startBridge(t, stub)
	got := call(t, mem, "u1", "plugin.update", `{"vault":"prod","plugin":"git"}`)
	res, _ := got["result"].(map[string]any)
	if got["ok"] != true || res["updated"] != true || res["planId"] != nil {
		t.Fatalf("quiet update: %v", got)
	}
	stub.mu.Lock()
	n := len(stub.applied)
	stub.mu.Unlock()
	if n != 0 {
		t.Fatal("a written update was installed again")
	}
}

// An update that adds no address and no tool is still shown before
// anything is asked when it adds something else, whatever that is.
func TestUpdateShowsEveryKindOfNew(t *testing.T) {
	for name, c := range map[string]struct {
		diff installer.UpdateDiff
		key  string
		want string
		asks string
	}{
		"daemon":  {installer.UpdateDiff{NewDaemons: []string{"relay"}}, "newDaemons", `["relay"]`, "adds 1 program in the vault"},
		"file":    {installer.UpdateDiff{NewExports: []string{"config"}}, "newExports", `["config"]`, "adds 1 file on " + device.This},
		"channel": {installer.UpdateDiff{NewChannels: []string{"proxy/raw"}}, "newChannels", `["proxy/raw"]`, "adds 1 local port or socket"},
		"dynamic": {installer.UpdateDiff{DynamicOn: true}, "dynamic", `true`, "may ask for more addresses later"},
		"source": {installer.UpdateDiff{NewSources: []installer.ToolSource{{Name: "git", Source: "pin", URL: "https://files.example.com/git"}}},
			"newSources", `[{"name":"git","source":"pin","url":"https://files.example.com/git"}]`, "gets 1 tool from another source"},
		"channel of a new daemon": {installer.UpdateDiff{NewChannels: []string{"relay/api"}, ChannelKinds: map[string]string{"relay/api": "TCP port without TLS"}},
			"newChannels", `["relay/api (TCP port without TLS)"]`, "adds 1 local port or socket"},
		"opened channel": {installer.UpdateDiff{OpenedChannels: []string{"proxy/api"}, ChannelKinds: map[string]string{"proxy/api": "TCP port with TLS"}},
			"openedChannels", `["proxy/api (TCP port with TLS)"]`, "makes 1 local port or socket easier to reach"},
		"runtime":  {installer.UpdateDiff{NewRuntimes: []string{"python", "shell"}}, "newRuntimes", `["python","shell"]`, "adds 2 runtimes"},
		"accepts":  {installer.UpdateDiff{NewAccepts: []string{"cv/git/v1/git-credential"}}, "newAccepts", `["cv/git/v1/git-credential"]`, "adds 1 call between plugins"},
		"provides": {installer.UpdateDiff{NewProvides: []string{"git: cv/git/v1/git-hosts"}}, "newProvides", `["git: cv/git/v1/git-hosts"]`, "adds 1 call between plugins"},
	} {
		t.Run(name, func(t *testing.T) {
			stub := newStub()
			stub.installed = []installer.Record{{ID: "git", Version: "0.1.0"}}
			stub.update = updateOf("0.2.0", nil, nil)
			stub.update.Diff = c.diff
			_, mem := startBridge(t, stub)
			got := call(t, mem, "u1", "plugin.update", `{"vault":"prod","plugin":"git"}`)
			res, _ := got["result"].(map[string]any)
			planID, _ := res["planId"].(string)
			if got["ok"] != true || res["updated"] != false || planID == "" {
				t.Fatalf("first answer: %v", got)
			}
			if shown, _ := json.Marshal(res[c.key]); string(shown) != c.want {
				t.Fatalf("%s = %s, want %s", c.key, shown, c.want)
			}
			stub.mu.Lock()
			n := len(stub.applied)
			stub.mu.Unlock()
			if n != 0 {
				t.Fatal("the update was applied before what is new was shown")
			}
			got = call(t, mem, "u2", "plugin.update", `{"vault":"prod","plugin":"git","planId":"`+planID+`"}`)
			if got["ok"] != true || got["result"].(map[string]any)["updated"] != true {
				t.Fatalf("second call: %v", got)
			}
			stub.mu.Lock()
			reason := stub.installReason
			stub.mu.Unlock()
			if want := "Update git in vault prod. It also " + c.asks; reason != want {
				t.Fatalf("asked %q, want %q", reason, want)
			}
		})
	}
}

// A new tool is shown with where it comes from, and every name of the
// plugin's own that the page lists is made safe to show first.
func TestUpdateListsAreSafeToShow(t *testing.T) {
	const flip, blank = "\u202e", "\u2800"
	long := "https://files.example.com/" + strings.Repeat("a", 400)
	stub := newStub()
	stub.installed = []installer.Record{{ID: "git", Version: "0.1.0"}}
	stub.update = updateOf("0.2.0", nil, nil)
	stub.update.Diff = installer.UpdateDiff{
		NewTools:       []resolver.Locked{{Name: "jq" + flip}},
		NewToolSources: []installer.ToolSource{{Name: "jq" + flip, Source: "pin", URL: long}},
		NewSources:     []installer.ToolSource{{Name: "git", Source: "pin" + blank, URL: "https://files.example.com/" + flip + "git"}},
		NewDaemons:     []string{"relay" + flip},
		NewExports:     []string{"config" + flip + "fnoc", blank},
		NewChannels:    []string{"relay" + flip + "/api"},
		OpenedChannels: []string{"proxy/api" + blank},
		ChannelKinds:   map[string]string{"relay" + flip + "/api": "socket", "proxy/api" + blank: "TCP port without TLS"},
		NewRuntimes:    []string{"shell" + flip},
		NewAccepts:     []string{"cv/git/v1/x" + flip},
		NewProvides:    []string{"git: cv/git/v1/y" + blank},
	}
	_, mem := startBridge(t, stub)
	got := call(t, mem, "u1", "plugin.update", `{"vault":"prod","plugin":"git"}`)
	res, _ := got["result"].(map[string]any)
	if got["ok"] != true || res["planId"] == "" {
		t.Fatalf("answer: %v", got)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(string(raw), flip+blank) {
		t.Fatalf("the answer holds a character that does not show: %q", raw)
	}
	for key, want := range map[string]string{
		"newTools":       `["jq<U+202E>"]`,
		"newDaemons":     `["relay<U+202E>"]`,
		"newExports":     `["config<U+202E>fnoc","<U+2800>"]`,
		"newChannels":    `["relay<U+202E>/api (socket)"]`,
		"openedChannels": `["proxy/api<U+2800> (TCP port without TLS)"]`,
		"newRuntimes":    `["shell<U+202E>"]`,
		"newAccepts":     `["cv/git/v1/x<U+202E>"]`,
		"newProvides":    `["git: cv/git/v1/y<U+2800>"]`,
		"newSources":     `[{"name":"git","source":"pin<U+2800>","url":"https://files.example.com/<U+202E>git"}]`,
	} {
		shown, _ := json.Marshal(res[key])
		if s := strings.NewReplacer(`\u003c`, "<", `\u003e`, ">").Replace(string(shown)); s != want {
			t.Errorf("%s = %s, want %s", key, s, want)
		}
	}
	from, _ := res["newToolSources"].([]any)
	if len(from) != 1 {
		t.Fatalf("newToolSources = %v", res["newToolSources"])
	}
	one, _ := from[0].(map[string]any)
	url, _ := one["url"].(string)
	if one["name"] != "jq<U+202E>" || one["source"] != "pin" || len([]rune(url)) != 200 || !strings.HasSuffix(url, "…") {
		t.Fatalf("newToolSources = %v", one)
	}
}
