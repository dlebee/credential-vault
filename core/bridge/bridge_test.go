package bridge_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/bridge"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/onepassword"
)

func startBridge(t *testing.T, core bridge.Core) (*bridge.Bridge, *bridge.Memory) {
	t.Helper()
	b, err := bridge.New(bridge.Config{Core: core, ActivityEvery: -1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	mem := bridge.NewMemory()
	t.Cleanup(mem.Close)
	if err := b.Attach(mem); err != nil {
		t.Fatal(err)
	}
	return b, mem
}

func call(t *testing.T, mem *bridge.Memory, id, cmd, args string) map[string]any {
	t.Helper()
	if args == "" {
		args = "{}"
	}
	mem.Inject([]byte(`{"id":"` + id + `","cmd":"` + cmd + `","args":` + args + `}`))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, raw := range mem.Sent() {
			var msg map[string]any
			if err := json.Unmarshal(raw, &msg); err != nil {
				t.Fatal(err)
			}
			if msg["id"] == id {
				return msg
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no reply for %s", id)
	return nil
}

func TestMalformedAndOversized(t *testing.T) {
	_, mem := startBridge(t, newStub())
	cases := []struct {
		name string
		msg  []byte
		want string
	}{
		{"empty", []byte(""), "invalid message"},
		{"not json", []byte("{"), "invalid message"},
		{"array", []byte(`[]`), "invalid message"},
		{"unknown field", []byte(`{"id":"1","cmd":"vault.list","args":{},"extra":1}`), "unknown field"},
		{"unknown args", []byte(`{"id":"2","cmd":"vault.list","args":{"nope":true}}`), "unknown field"},
		{"duplicate", []byte(`{"id":"3","id":"4","cmd":"vault.list","args":{}}`), "duplicate field"},
		{"bad vault", []byte(`{"id":"5","cmd":"vault.create","args":{"name":"PROD"}}`), "invalid vault name"},
		{"unknown cmd", []byte(`{"id":"6","cmd":"nope.cmd","args":{}}`), "unknown command"},
		{"askSecret", []byte(`{"id":"7","cmd":"askSecret","args":{}}`), "unknown command"},
		{"bad id", []byte(`{"id":"","cmd":"vault.list","args":{}}`), "invalid id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(mem.Sent())
			mem.Inject(tc.msg)
			deadline := time.Now().Add(time.Second)
			var got map[string]any
			for time.Now().Before(deadline) {
				sent := mem.Sent()
				if len(sent) > before {
					if err := json.Unmarshal(sent[len(sent)-1], &got); err != nil {
						t.Fatal(err)
					}
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if got == nil {
				t.Fatal("no reply")
			}
			if got["ok"] != false {
				t.Fatalf("ok=%v", got["ok"])
			}
			if got["error"] != tc.want {
				t.Fatalf("error %q, want %q", got["error"], tc.want)
			}
		})
	}

	t.Run("oversized", func(t *testing.T) {
		prefix := []byte(`{"id":"big1","cmd":"vault.list","args":{}}`)
		big := make([]byte, bridge.MaxMessageBytes+1)
		copy(big, prefix)
		for i := len(prefix); i < len(big); i++ {
			big[i] = ' '
		}
		before := len(mem.Sent())
		mem.Inject(big)
		deadline := time.Now().Add(time.Second)
		var got map[string]any
		for time.Now().Before(deadline) {
			sent := mem.Sent()
			if len(sent) > before {
				if err := json.Unmarshal(sent[len(sent)-1], &got); err != nil {
					t.Fatal(err)
				}
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if got == nil || got["error"] != "message too large" {
			t.Fatalf("got %#v", got)
		}
		if got["id"] != "big1" {
			t.Fatalf("id %v, want big1", got["id"])
		}
	})
}

// The page saves the order of the vaults, and the list says which vault a
// tool uses now.
func TestVaultOrderAndUses(t *testing.T) {
	stub := newStub()
	_, mem := startBridge(t, stub)
	got := call(t, mem, "a", "vault.order", `{"vaults":["prod","dev"]}`)
	if got["ok"] != true {
		t.Fatalf("%v", got)
	}
	stub.mu.Lock()
	saved := strings.Join(stub.order, " ")
	stub.mu.Unlock()
	if saved != "prod dev" {
		t.Fatalf("saved %q", saved)
	}
	if got := call(t, mem, "b", "vault.order", `{"vaults":["../prod"]}`); got["ok"] != false {
		t.Fatalf("a name that is no vault's: %v", got)
	}
	list := call(t, mem, "c", "vault.list", "{}")
	uses, _ := list["result"].(map[string]any)["uses"].([]any)
	if len(uses) != 1 {
		t.Fatalf("uses %v", list)
	}
	if use := uses[0].(map[string]any); use["tool"] != "az" || use["vault"] != "prod" {
		t.Fatalf("uses %v", use)
	}
}

func TestStubListCreateAndSettings(t *testing.T) {
	_, mem := startBridge(t, newStub())
	got := call(t, mem, "a", "vault.list", "{}")
	if got["ok"] != true {
		t.Fatalf("%v", got)
	}
	got = call(t, mem, "s0", "vault.create", `{"name":"prod"}`)
	if got["ok"] != false || got["error"] != "Finish setup first" {
		t.Fatalf("create before setup: %v", got)
	}
	got = call(t, mem, "s1", "setup.start", "{}")
	if got["ok"] != true {
		t.Fatalf("setup.start %v", got)
	}
	if got["result"].(map[string]any)["done"] != true {
		t.Fatalf("setup result %v", got["result"])
	}
	got = call(t, mem, "b", "vault.create", `{"name":"prod","unlockFor":"15m"}`)
	if got["ok"] != true {
		t.Fatalf("%v", got)
	}
	res := got["result"].(map[string]any)
	if res["name"] != "prod" {
		t.Fatalf("%v", res)
	}
	list := call(t, mem, "l2", "vault.list", "{}")
	if list["ok"] != true {
		t.Fatalf("list %v", list)
	}
	listed := list["result"].(map[string]any)["vaults"].([]any)
	if len(listed) != 1 || listed[0].(map[string]any)["unlockFor"] != "15m" {
		t.Fatalf("unlockFor %v", listed)
	}
	if _, ok := res["shown"]; !ok {
		t.Fatalf("shown missing: %v", res)
	}
	if _, ok := res["recoveryCode"]; ok {
		t.Fatalf("recovery code crossed the bridge: %v", res)
	}
	got = call(t, mem, "c", "plugin.catalog", "{}")
	if got["ok"] != true {
		t.Fatalf("%v", got)
	}
	plugins := got["result"].(map[string]any)["plugins"].([]any)
	if len(plugins) != 10 {
		t.Fatalf("catalog %d", len(plugins))
	}
	for _, p := range plugins {
		id := p.(map[string]any)["id"]
		if id == "hello" {
			t.Fatal("hello listed in catalog")
		}
	}
	got = call(t, mem, "d", "settings.get", "{}")
	if got["ok"] != true {
		t.Fatalf("%v", got)
	}
	got = call(t, mem, "e", "settings.paired", `{"mcpEnabled":false,"showVaultNames":true,"apps":[]}`)
	if got["ok"] != false || got["error"] != "unknown command" {
		t.Fatalf("settings.paired still accepted: %v", got)
	}
	got = call(t, mem, "g1", "settings.general", `{"lockOnSleep":true,"maxUnlock":"8h","startAtLogin":true,"appearance":"dark","menuBar":true}`)
	if got["ok"] != true {
		t.Fatalf("settings.general %v", got)
	}
	if _, ok := got["result"].(map[string]any)["lockOnQuit"]; ok {
		t.Fatal("lockOnQuit still in settings.general")
	}
}

// A bad account written into the file turns 1Password off, and nothing else.
func TestABadAccountInTheSettingsFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "settings.json")
	f, err := bridge.OpenFileSettings(root)
	if err != nil {
		t.Fatal(err)
	}
	s, err := f.Get()
	if err != nil {
		t.Fatal(err)
	}
	s.Buddy.Size = "slim"
	s.Integrations.OnePassword = bridge.OnePasswordSettings{On: true, Account: "my-team.1password.com"}
	if err := f.Put(s); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(b, []byte("my-team.1password.com"), []byte("--help"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := f.Get()
	if err != nil || got.Integrations.OnePassword.On || got.Buddy.Size != "slim" {
		t.Fatalf("%+v, %v", got, err)
	}
}

func TestIntegrationSettings(t *testing.T) {
	_, mem := startBridge(t, newStub())
	on := func(id string) any {
		got := call(t, mem, id, "settings.get", `{}`)
		in := got["result"].(map[string]any)["integrations"].(map[string]any)
		return in["onePassword"].(map[string]any)["on"]
	}
	if on("i1") != false {
		t.Fatal("1Password is on by default")
	}
	got := call(t, mem, "i2", "settings.integrations", `{"onePassword":{"on":true,"account":"--help"}}`)
	if got["ok"] != false || on("i3") != false {
		t.Fatalf("a bad account was saved: %v", got)
	}
	got = call(t, mem, "i4", "settings.integrations", `{"onePassword":{"on":true,"account":"my-team.1password.com"}}`)
	if got["ok"] != onepassword.Supported || on("i5") != onepassword.Supported {
		t.Fatalf("settings.integrations %v", got)
	}
}

// The buddy is a window of its own: saving a setting tells every window.
func TestSavedSettingsReachEveryWindow(t *testing.T) {
	_, mem := startBridge(t, newStub())
	got := call(t, mem, "b1", "settings.buddy", `{"show":"always","vaults":"all","size":"slim","keepOpenAdds":"15m","remindBefore":"2m","notify":false}`)
	if got["ok"] != true {
		t.Fatalf("settings.buddy %v", got)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		for _, raw := range mem.Sent() {
			m := string(raw)
			if strings.Contains(m, `"event":"settings.changed"`) && strings.Contains(m, `"size":"slim"`) && strings.Contains(m, `"general":{`) {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("settings.changed not delivered")
}

func TestEventsFromStub(t *testing.T) {
	core := newStub()
	_, mem := startBridge(t, core)
	core.events <- engineEvent("vault", "prod", "open")
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		for _, raw := range mem.Sent() {
			if strings.Contains(string(raw), `"event":"vault.changed"`) {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("vault.changed not delivered")
}

func engineEvent(kind, vault, state string) engine.Event {
	return engine.Event{Kind: engine.EventKind(kind), Vault: vault, State: state, Time: time.Now().UTC()}
}

func TestDeveloperFolderNeedsApproval(t *testing.T) {
	core := newStub()
	core.approveErr = errString("Touch ID was not approved")
	_, mem := startBridge(t, core)
	got := call(t, mem, "cat1", "settings.catalog", `{"checkUpdates":"daily","installUpdates":"ask","developerFolder":true}`)
	if got["ok"] != false {
		t.Fatalf("turned on without approval: %v", got)
	}
	core.approveErr = nil
	got = call(t, mem, "cat2", "settings.catalog", `{"checkUpdates":"daily","installUpdates":"ask","developerFolder":true}`)
	if got["ok"] != true {
		t.Fatalf("approved catalog %v", got)
	}
}

func TestRecoverArgsHaveNoCode(t *testing.T) {
	_, mem := startBridge(t, newStub())
	got := call(t, mem, "r1", "vault.recover", `{"method":"touchid","code":"AAAA-BBBB"}`)
	if got["ok"] != false {
		t.Fatalf("code accepted: %v", got)
	}
	got = call(t, mem, "r2", "vault.recover", `{"method":"touchid"}`)
	if got["ok"] != true {
		t.Fatalf("recover %v", got)
	}
	res := got["result"].(map[string]any)
	if res["recovered"] != true {
		t.Fatalf("%v", res)
	}
	if _, ok := res["vaults"]; !ok {
		t.Fatalf("vaults missing: %v", res)
	}
	got = call(t, mem, "r3", "vault.newRecoveryCode", `{}`)
	if got["ok"] != true {
		t.Fatalf("new code %v", got)
	}
	res = got["result"].(map[string]any)
	if res["shown"] != true {
		t.Fatalf("%v", res)
	}
	if _, ok := res["recoveryCode"]; ok {
		t.Fatal("recovery code crossed the bridge")
	}
}

func TestMessageBound(t *testing.T) {
	core := newStub()
	hold := make(chan struct{})
	core.unlockHold = hold
	_, mem := startBridge(t, core)

	const n = 50
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("u%02d", i)
		mem.Inject([]byte(`{"id":"` + id + `","cmd":"vault.unlock","args":{"vault":"prod"}}`))
	}

	minRefused := n - bridge.MaxInFlight - bridge.MaxQueued
	deadline := time.Now().Add(2 * time.Second)
	var refused int
	refusedIDs := map[string]bool{}
	stable := 0
	lastRefused := -1
	for time.Now().Before(deadline) {
		refused = 0
		refusedIDs = map[string]bool{}
		for _, raw := range mem.Sent() {
			var msg map[string]any
			if err := json.Unmarshal(raw, &msg); err != nil {
				t.Fatal(err)
			}
			if msg["error"] != "too many commands" {
				continue
			}
			id, _ := msg["id"].(string)
			if id == "" {
				t.Fatalf("overflow reply lost id: %v", msg)
			}
			if refusedIDs[id] {
				t.Fatalf("duplicate overflow reply for %s", id)
			}
			refusedIDs[id] = true
			refused++
		}
		core.mu.Lock()
		running := core.inUnlock
		peak := core.maxUnlock
		core.mu.Unlock()
		if refused == lastRefused {
			stable++
		} else {
			stable = 0
			lastRefused = refused
		}
		if running == bridge.MaxInFlight && refused >= minRefused && peak <= bridge.MaxInFlight && stable >= 4 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	core.mu.Lock()
	peak := core.maxUnlock
	running := core.inUnlock
	core.mu.Unlock()
	if peak > bridge.MaxInFlight {
		t.Fatalf("handlers at once %d, want at most %d", peak, bridge.MaxInFlight)
	}
	if running > bridge.MaxInFlight {
		t.Fatalf("in flight %d, want at most %d", running, bridge.MaxInFlight)
	}
	if refused < minRefused {
		t.Fatalf("refused %d, want at least %d", refused, minRefused)
	}

	close(hold)

	wantOK := n - refused
	deadline = time.Now().Add(2 * time.Second)
	var ok int
	for time.Now().Before(deadline) {
		ok = 0
		seen := map[string]bool{}
		for _, raw := range mem.Sent() {
			var msg map[string]any
			if err := json.Unmarshal(raw, &msg); err != nil {
				t.Fatal(err)
			}
			id, _ := msg["id"].(string)
			if id == "" || seen[id] || refusedIDs[id] {
				continue
			}
			if msg["ok"] == true {
				seen[id] = true
				ok++
			}
		}
		if ok == wantOK {
			if ok+refused != n {
				t.Fatalf("ok %d + refused %d != %d", ok, refused, n)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("ok replies %d, want %d", ok, wantOK)
}

func TestUserWaitHasNoTimeout(t *testing.T) {
	core := newStub()
	hold := make(chan struct{})
	core.recoverHold = hold
	core.planHold = true
	b, err := bridge.New(bridge.Config{Core: core, ActivityEvery: -1, CommandWait: 80 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	mem := bridge.NewMemory()
	t.Cleanup(mem.Close)
	if err := b.Attach(mem); err != nil {
		t.Fatal(err)
	}

	done := make(chan map[string]any, 1)
	go func() {
		done <- callWait(t, mem, "r1", "vault.recover", `{"method":"touchid"}`, 2*time.Second)
	}()
	time.Sleep(200 * time.Millisecond)
	select {
	case got := <-done:
		t.Fatalf("vault.recover finished before the prompt: %v", got)
	default:
	}
	close(hold)
	got := <-done
	if got["ok"] != true {
		t.Fatalf("vault.recover %v", got)
	}
	if got["result"].(map[string]any)["vaults"] != float64(1) {
		t.Fatalf("recover result %v", got["result"])
	}

	got = callWait(t, mem, "p1", "plugin.plan", `{"vault":"prod","owner":"acme","repo":"hello"}`, 2*time.Second)
	if got["ok"] != false {
		t.Fatalf("plugin.plan should time out: %v", got)
	}
}

// A command with a time limit (plugin.plan here, like plugin.event) that
// asks the person is not timed out while they answer: the bridge stops its
// limit and tells the page (request.waiting) for that request.
func TestPromptLiftsTheCommandLimit(t *testing.T) {
	core := newStub()
	answer := make(chan struct{})
	core.planPrompt = answer
	b, err := bridge.New(bridge.Config{Core: core, ActivityEvery: -1, CommandWait: 80 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	mem := bridge.NewMemory()
	t.Cleanup(mem.Close)
	if err := b.Attach(mem); err != nil {
		t.Fatal(err)
	}
	done := make(chan map[string]any, 1)
	go func() {
		done <- callWait(t, mem, "w1", "plugin.plan", `{"vault":"prod","owner":"acme","repo":"hello"}`, 3*time.Second)
	}()
	time.Sleep(300 * time.Millisecond) // well past the 80 ms limit
	select {
	case got := <-done:
		t.Fatalf("timed out while the person was asked: %v", got)
	default:
	}
	signaled := false
	for _, raw := range mem.Sent() {
		var msg map[string]any
		if err := json.Unmarshal(raw, &msg); err != nil {
			t.Fatal(err)
		}
		if msg["event"] == "request.waiting" && msg["data"].(map[string]any)["id"] == "w1" {
			signaled = true
		}
	}
	if !signaled {
		t.Fatal("no request.waiting for w1")
	}
	close(answer)
	if got := <-done; got["ok"] != true {
		t.Fatalf("plugin.plan after the answer: %v", got)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func callWait(t *testing.T, mem *bridge.Memory, id, cmd, args string, wait time.Duration) map[string]any {
	t.Helper()
	if args == "" {
		args = "{}"
	}
	mem.Inject([]byte(`{"id":"` + id + `","cmd":"` + cmd + `","args":` + args + `}`))
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		for _, raw := range mem.Sent() {
			var msg map[string]any
			if err := json.Unmarshal(raw, &msg); err != nil {
				t.Fatal(err)
			}
			if msg["id"] == id {
				return msg
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no reply for %s %s", id, cmd)
	return nil
}

// One approval covers the plugin and the optional tools ticked with it, so
// the prompt names them; unticked tools are not mentioned or installed.
func TestInstallNamesChosenOptionalTools(t *testing.T) {
	stub := newStub()
	_, mem := startBridge(t, stub)
	for _, c := range []struct {
		args, want string
		tool       bool
	}{
		{`"optional":{"kubelogin":true}`, "Add “Azure CLI” (azure-cli) to vault prod with kubelogin", true},
		{`"optional":{"kubelogin":false}`, "Add “Azure CLI” (azure-cli) to vault prod", false},
		{`"variables":null`, "Add “Azure CLI” (azure-cli) to vault prod", false},
	} {
		n := fmt.Sprint(len(c.args))
		got := callWait(t, mem, "p"+n, "plugin.plan", `{"vault":"prod","owner":"acme","repo":"azure"}`, 2*time.Second)
		if got["ok"] != true {
			t.Fatalf("plan: %v", got)
		}
		planID, _ := got["result"].(map[string]any)["planId"].(string)
		got = call(t, mem, "i"+n, "plugin.install", `{"planId":"`+planID+`",`+c.args+`}`)
		if got["ok"] != true {
			t.Fatalf("install %s: %v", c.args, got)
		}
		stub.mu.Lock()
		reason, chosen := stub.installReason, stub.installChoices.Optional["kubelogin"]
		stub.mu.Unlock()
		if reason != c.want || chosen != c.tool {
			t.Fatalf("%s: reason %q, kubelogin %v", c.args, reason, chosen)
		}
	}
}
