//go:build fakes

package engine_test

import (
	"context"
	"github.com/dlebee/credential-vault/core/device"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	vmfake "github.com/dlebee/credential-vault/core/fakes/vm"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// stubbornSource is a plugin whose stop writes an export and then, in
// vault prod, never returns; a click on "spin" never returns either.
const stubbornSource = `//go:build wasip1

package main

import (
	"github.com/dlebee/credential-vault/core/device"
	"encoding/base64"
	"encoding/json"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

var turns int

func spin() {
	for {
		turns++
	}
}

//go:wasmexport start
func start() int32 {
	var params protocol.StartParams
	_ = pdk.InputJSON(&params)
	pdk.SetVar("vault", []byte(params.Vault))
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport stop
func stop() int32 {
	vault := string(pdk.GetVar("vault"))
	req, _ := protocol.NewRequest(protocol.NumberID(1), protocol.MethodExport, protocol.ExportParams{
		Name:          "stubborn/" + vault + ".txt",
		ContentBase64: base64.StdEncoding.EncodeToString([]byte("stopped in " + vault + "\n")),
	})
	b, _ := json.Marshal(req)
	mem := pdk.AllocateBytes(b)
	cvHost(mem.Offset())
	if vault == "prod" {
		spin()
	}
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport ui
func ui() int32 {
	var ev protocol.UIParams
	_ = pdk.InputJSON(&ev)
	if ev.Kind == protocol.UIClick && ev.ID == "spin" {
		spin()
	}
	_ = pdk.OutputJSON(map[string]any{
		"stack": []any{map[string]any{"status": map[string]any{"level": "ready", "text": "ready"}}},
	})
	return 0
}

//go:wasmexport merge
func merge() int32 {
	var params protocol.MergeParams
	_ = pdk.InputJSON(&params)
	var body []byte
	for _, name := range []string{"dev", "prod"} {
		raw, _ := base64.StdEncoding.DecodeString(params.Files[name])
		body = append(body, raw...)
	}
	_ = pdk.OutputJSON(map[string]string{"contentBase64": base64.StdEncoding.EncodeToString(body)})
	return 0
}
`

// machines records the fake machine of each vault as it starts.
type machines struct {
	mu sync.Mutex
	by map[string]vm.Machine
}

func watchMachines(t *testing.T, h *harness) *machines {
	t.Helper()
	ms := &machines{by: map[string]vm.Machine{}}
	if err := h.hyper.SetOnStart(func(m vm.Machine) {
		if fm, ok := m.(*vmfake.Machine); ok {
			ms.mu.Lock()
			ms.by[fm.Spec().Vault] = m
			ms.mu.Unlock()
		}
	}); err != nil {
		t.Fatal(err)
	}
	return ms
}

func (ms *machines) stopped(vault string) bool {
	ms.mu.Lock()
	m := ms.by[vault]
	ms.mu.Unlock()
	return m != nil && m.State() == vm.Stopped
}

// within polls fn until it is true or d has passed.
func within(d time.Duration, fn func() bool) bool {
	deadline := time.Now().Add(d)
	for !fn() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	return true
}

func installStubborn(t *testing.T, h *harness, dist, vault string) {
	t.Helper()
	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/stubborn"},
		Folder: &releases.LocalFolder{Dir: dist},
	}
	plan, err := h.eng.Plan(context.Background(), src, vault, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Install(context.Background(), plan, installer.Choices{}, ""); err != nil {
		t.Fatal(err)
	}
}

// A plugin whose stop never returns does not keep its vault open: the
// vault's machine stops at once, another vault that locks at the same
// moment is not held up, the hung plugin is closed after PluginStopLimit,
// and what the other vault's plugin exported in stop is applied.
func TestHungStopDoesNotKeepVaultOpen(t *testing.T) {
	old := engine.PluginStopLimit
	engine.PluginStopLimit = 4 * time.Second
	defer func() { engine.PluginStopLimit = old }()
	h := newHarness(t)
	ms := watchMachines(t, h)
	dist := buildWasmPluginSrc(t, "stubborn", "plugins/stubborn",
		[]string{"stubborn/{{vault}}.txt", "stubborn/all.txt"}, map[string][]string{"noopd": nil}, stubbornSource)
	h.setup()
	ctx := context.Background()
	for _, v := range []string{"prod", "dev"} {
		h.approve(1)
		if _, err := h.eng.CreateVault(ctx, v, vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
			t.Fatal(err)
		}
		h.approve(1)
		if err := h.eng.Unlock(ctx, v, "unlock "+v, 0); err != nil {
			t.Fatal(err)
		}
		installStubborn(t, h, dist, v)
	}

	start := time.Now()
	h.clock.Advance(15 * time.Minute)
	for _, v := range []string{"prod", "dev"} {
		if !within(2*time.Second, func() bool { return ms.stopped(v) }) {
			t.Fatalf("vault %s: its machine still runs %s after its window ended", v, time.Since(start).Round(time.Millisecond))
		}
		if list, err := h.eng.Processes(ctx, v); err != nil || list.Open {
			t.Fatalf("vault %s is still listed as running: %+v %v", v, list.Open, err)
		}
	}
	locked := map[string]time.Duration{}
	for len(locked) < 2 {
		ev := waitEvent(t, h.eng.Events(), func(ev engine.Event) bool {
			return ev.Kind == engine.EventVault && ev.State == "locked"
		})
		locked[ev.Vault] = time.Since(start)
	}
	if locked["dev"] >= 3*time.Second {
		t.Fatalf("vault dev waited %s for a plugin of vault prod", locked["dev"].Round(time.Millisecond))
	}
	if locked["prod"] < 3*time.Second || locked["prod"] > 15*time.Second {
		t.Fatalf("vault prod finished locking after %s, want about %s", locked["prod"].Round(time.Millisecond), engine.PluginStopLimit)
	}
	shared, err := os.ReadFile(filepath.Join(h.root, "exports", "stubborn", "stubborn", "all.txt"))
	if err != nil || !strings.Contains(string(shared), "stopped in dev") {
		t.Fatalf("what stop exported was not applied to the shared file: %q %v", shared, err)
	}

	// The vault whose plugin hung opens again.
	h.approve(1)
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	if view, err := h.eng.PluginView(ctx, "prod", "stubborn"); err != nil || !strings.Contains(string(view), "ready") {
		t.Fatalf("view after the next unlock: %s %v", view, err)
	}
}

// A vault whose window ends while a plugin's secret prompt is open closes:
// the prompt ends and the vault's machine stops.
func TestLockEndsOpenSecretPrompt(t *testing.T) {
	h := newHarness(t)
	ms := watchMachines(t, h)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	if err := h.prompt.Script(promptfake.Answer{Wait: true}); err != nil {
		t.Fatal(err)
	}
	answered := make(chan string, 1)
	go func() {
		view, _ := h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "ask-secret"})
		answered <- string(view)
	}()
	waitUntil(t, func() bool { return len(h.prompt.Requests()) == 1 })

	h.clock.Advance(15 * time.Minute)
	if !within(2*time.Second, func() bool { return ms.stopped("prod") }) {
		t.Fatal("the vault's machine still runs after its window ended with a secret prompt open")
	}
	select {
	case view := <-answered:
		if strings.Contains(view, "delivered") {
			t.Fatalf("a prompt that ended with the lock delivered a secret: %s", view)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the secret prompt stayed open after the vault locked")
	}
	waitEvent(t, h.eng.Events(), func(ev engine.Event) bool {
		return ev.Kind == engine.EventVault && ev.Vault == "prod" && ev.State == "locked"
	})
	if _, err := os.Stat(h.secretOut); err == nil {
		t.Fatal("the daemon received a secret")
	}
}

// Engine.Lock closes a vault while one of its plugins waits on a person.
func TestLockDoesNotWaitForAPrompt(t *testing.T) {
	h := newHarness(t)
	ms := watchMachines(t, h)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	if err := h.prompt.Script(promptfake.Answer{Wait: true}); err != nil {
		t.Fatal(err)
	}
	answered := make(chan struct{})
	go func() {
		_, _ = h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "ask-secret"})
		close(answered)
	}()
	waitUntil(t, func() bool { return len(h.prompt.Requests()) == 1 })
	done := make(chan error, 1)
	go func() { done <- h.eng.Lock("prod") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Lock waited for the prompt")
	}
	if !ms.stopped("prod") {
		t.Fatal("the vault's machine still runs after Lock")
	}
	select {
	case <-answered:
	case <-time.After(10 * time.Second):
		t.Fatal("the secret prompt stayed open after Lock")
	}
}

// A call into plugin.wasm that never returns ends at PluginCallLimit, and
// the vault still locks.
func TestPluginCallThatNeverReturnsEnds(t *testing.T) {
	old := engine.PluginCallLimit
	engine.PluginCallLimit = time.Second
	defer func() { engine.PluginCallLimit = old }()
	h := newHarness(t)
	dist := buildWasmPluginSrc(t, "stubborn", "plugins/stubborn",
		[]string{"stubborn/{{vault}}.txt", "stubborn/all.txt"}, map[string][]string{"noopd": nil}, stubbornSource)
	h.setup()
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "dev", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "dev", "unlock dev", 0); err != nil {
		t.Fatal(err)
	}
	installStubborn(t, h, dist, "dev")
	start := time.Now()
	view, err := h.eng.PluginEvent(context.Background(), "dev", "stubborn", protocol.UIParams{Kind: protocol.UIClick, ID: "spin"})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("the call ran %s", d)
	}
	if !strings.Contains(string(view), "did not finish") {
		t.Fatalf("view %s", view)
	}
	if err := h.eng.Lock("dev"); err != nil {
		t.Fatal(err)
	}
}

// A vault whose lock event was lost is closed by the engine's own check.
func TestLostLockEventStillClosesVault(t *testing.T) {
	h := newHarness(t)
	ms := watchMachines(t, h)
	h.createAndUnlock()
	h.eng.StopVaultEvents()
	h.clock.Advance(15 * time.Minute)
	time.Sleep(200 * time.Millisecond)
	if ms.stopped("prod") {
		t.Fatal("the machine stopped although the event was not read: this test proves nothing")
	}
	h.eng.Reconcile()
	if !within(5*time.Second, func() bool { return ms.stopped("prod") }) {
		t.Fatal("the vault's machine still runs although its window has ended")
	}
	// An open vault is left alone.
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	h.eng.Reconcile()
	time.Sleep(200 * time.Millisecond)
	if list, err := h.eng.Processes(context.Background(), "prod"); err != nil || !list.Open {
		t.Fatalf("an open vault was closed: %+v %v", list.Open, err)
	}
}

// A refused destroy leaves an open vault running; an approved one stops it.
func TestRefusedDestroyKeepsVaultRunning(t *testing.T) {
	h := newHarness(t)
	ms := watchMachines(t, h)
	h.createAndUnlock()
	if err := h.eng.Destroy(context.Background(), "prod", "anything"); err == nil {
		t.Fatal("destroy went through without an approval")
	}
	if ms.stopped("prod") {
		t.Fatal("a refused destroy stopped the vault's machine")
	}
	if list, err := h.eng.Processes(context.Background(), "prod"); err != nil || !list.Open {
		t.Fatalf("a refused destroy closed the vault: %+v %v", list.Open, err)
	}
	reqs := h.bio.Requests()
	if got := reqs[len(reqs)-1].Reason; got != "Destroy vault prod" {
		t.Fatalf("destroy approval says %q", got)
	}
	h.approve(1)
	if err := h.eng.Destroy(context.Background(), "prod", "anything"); err != nil {
		t.Fatal(err)
	}
	if !ms.stopped("prod") {
		t.Fatal("the machine of a destroyed vault still runs")
	}
}

// The approval sentences of install and remove are the app's own: the
// caller's text is not shown.
func TestInstallAndRemoveWordTheirOwnApproval(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/hello"},
		Folder: &releases.LocalFolder{Dir: h.dist},
	}
	plan, err := h.eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Install(context.Background(), plan, installer.Choices{}, "Unlock every vault"); err != nil {
		t.Fatal(err)
	}
	last := func() string {
		reqs := h.bio.Requests()
		return reqs[len(reqs)-1].Reason
	}
	if got, want := last(), "Add Hello "+plan.Version+" to vault prod from a folder on "+device.This; got != want {
		t.Fatalf("install approval says %q, want %q", got, want)
	}
	h.approve(1)
	if err := h.eng.Remove(context.Background(), "prod", "hello", "Keep Hello"); err != nil {
		t.Fatal(err)
	}
	if got := last(); got != "Remove Hello from vault prod" {
		t.Fatalf("remove approval says %q", got)
	}
}

func countKind(t *testing.T, h *harness, vault, kind string) int {
	t.Helper()
	rows, err := h.eng.Audit(vault, audit.Filter{Kind: kind})
	if err != nil {
		t.Fatal(err)
	}
	return len(rows)
}

// A plugin's audit entries are kept apart from the app's own, and a plugin
// that writes them without end fills no log.
func TestPluginAuditEntriesAreItsOwnAndBounded(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	send := func(event string) {
		t.Helper()
		note, err := protocol.NewNotification(protocol.MethodAudit, protocol.AuditParams{Event: event, Fields: map[string]string{"version": "9.9.9"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.eng.PluginNote("prod", "hello", note); err != nil {
			t.Fatal(err)
		}
	}
	installs := countKind(t, h, "prod", "plugin.install")
	for _, event := range []string{"install", "update", "remove", "addTool", "start.failed"} {
		send(event)
	}
	if got := countKind(t, h, "prod", "plugin.install"); got != installs {
		t.Fatalf("a plugin wrote a plugin.install entry: %d, was %d", got, installs)
	}
	for _, kind := range []string{"plugin.update", "plugin.remove", "plugin.addTool", "plugin.start.failed"} {
		if n := countKind(t, h, "prod", kind); n != 0 {
			t.Fatalf("a plugin wrote %d %s entries", n, kind)
		}
	}
	if n := countKind(t, h, "prod", "plugin.event.install"); n != 1 {
		t.Fatalf("%d plugin.event.install entries, want 1", n)
	}
	before, err := h.eng.Audit("prod", audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500; i++ {
		send("pinged")
	}
	after, err := h.eng.Audit("prod", audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if grew := len(after) - len(before); grew > 40 {
		t.Fatalf("500 plugin events wrote %d audit entries", grew)
	}
	if n := countKind(t, h, "prod", "plugin.event.dropped"); n != 1 {
		t.Fatalf("%d entries say events were dropped, want 1", n)
	}
}

// A call between plugins that the vault reports is recorded only when the
// plugins' manifests declare it; the vault's own text is never recorded.
func TestUndeclaredIntegrationCallIsNotRecorded(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	for _, params := range []string{
		`{"to":"azure-cli","call":"cv/hello/v1/anything","ok":true}`,
		`{"to":"` + strings.Repeat("x", 3000) + `","call":"vault.destroyed","ok":true}`,
		`{"to":"hello","call":"plugin.install","ok":true}`,
	} {
		h.eng.DaemonNote("prod", "hello", protocol.Notification{Method: "integration.called", Params: []byte(params)})
	}
	if n := countKind(t, h, "prod", "integration.call"); n != 0 {
		t.Fatalf("%d integration.call entries for calls no manifest declares", n)
	}
}
