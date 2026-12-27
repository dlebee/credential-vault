//go:build fakes

package main

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	vmfake "github.com/dlebee/credential-vault/core/fakes/vm"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/vaults"
)

type sealBridge struct{ a biometric.Approver }

func (b sealBridge) Approve(ctx context.Context, req sealer.Request) (sealer.Result, error) {
	res, err := b.a.Approve(ctx, biometric.Request{Vault: req.Vault, Reason: req.Reason})
	if err != nil {
		return sealer.Result{}, err
	}
	switch res {
	case biometric.Approved:
		return sealer.Result{Decision: sealer.Approved}, nil
	case biometric.TimedOut:
		return sealer.Result{Decision: sealer.TimedOut}, nil
	default:
		return sealer.Result{Decision: sealer.Cancelled}, nil
	}
}

type pubDNS struct{}

func (pubDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}}, nil
}

func fakeEngine(t *testing.T) (*engine.Engine, *biofake.Approver, string) {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "cvm6")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	bio := biofake.New()
	pr := promptfake.New()
	enc := sealfake.New(sealBridge{a: bio})
	hyper := vmfake.New()
	eng, err := engine.New(engine.Config{
		Root:        root,
		Approver:    bio,
		Sealer:      enc,
		Hypervisor:  hyper,
		Prompt:      pr,
		DialContext: (&net.Dialer{}).DialContext,
		Resolver:    pubDNS{},
		Arch:        runtime.GOARCH,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	return eng, bio, root
}

func TestHandlerStatusFakesEngine(t *testing.T) {
	eng, bio, root := fakeEngine(t)
	if err := bio.Script(biometric.Approved, biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := eng.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	h := &Handler{Root: root, Version: appVersion, Engine: eng}
	st, err := h.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Vaults) != 1 || st.Vaults[0].Name != "prod" || st.Vaults[0].State != "locked" {
		t.Fatalf("status %+v", st)
	}
}

func TestHandlerMCPFakesEngine(t *testing.T) {
	eng, bio, root := fakeEngine(t)
	if err := bio.Script(biometric.Approved, biometric.Approved); err != nil {
		t.Fatal(err)
	}
	pairs, err := mcp.OpenPairings(mcp.PairingsConfig{Root: root, Approver: bio})
	if err != nil {
		t.Fatal(err)
	}
	if err := pairs.SetEnabled(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	paired, err := pairs.Pair(context.Background(), "Test App")
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{
		Root:      root,
		Engine:    eng,
		MCPServer: mcp.NewServer(NewMCPEngine(eng, bio), pairs),
		Version:   appVersion,
	}

	client, server := net.Pipe()
	defer client.Close()
	done := make(chan error, 1)
	go func() {
		done <- h.MCP(context.Background(), paired.Code, server)
	}()

	if _, err := io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("initialize reply: %v", err)
	}
	if n == 0 {
		t.Fatal("empty initialize reply")
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("MCP serve did not return")
	}
}

func TestMCPEngineList(t *testing.T) {
	eng, bio, _ := fakeEngine(t)
	if err := bio.Script(biometric.Approved, biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := eng.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	m := NewMCPEngine(eng, bio)
	list, err := m.ListVaults(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "prod" {
		t.Fatalf("%+v", list)
	}
}

// What a paired app reads of a vault's audit log goes through the
// allow-list, and what the server records about the app is written to the
// vault's log or, with no vault, the installation's.
func TestMCPEngineActivityAndAudit(t *testing.T) {
	eng, bio, _ := fakeEngine(t)
	if err := bio.Script(biometric.Approved, biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := eng.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	m := NewMCPEngine(eng, bio)
	const secret = "SECRET-TEXT"
	m.Audit("prod", "plugin.event.deploy", map[string]string{"message": secret})
	m.Audit("prod", "integration.call", map[string]string{"command": secret})
	m.Audit("prod", mcp.AuditCall, map[string]string{"pair": "p1", "app": "Test App", "tool": "lock_vault", "result": "locked"})
	m.Audit("", mcp.AuditConnect, map[string]string{"pair": "p1", "app": "Test App", "pid": "42"})

	got, err := m.Activity(context.Background(), "prod", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Event != "vault.created" {
		t.Fatalf("activity %+v", got)
	}
	for _, e := range got {
		for k, v := range e.Detail {
			if strings.Contains(v, secret) {
				t.Fatalf("%s holds %q", k, v)
			}
		}
	}

	inVault, err := eng.Audit("prod", audit.Filter{Kind: mcp.AuditCall})
	if err != nil || len(inVault) != 1 || inVault[0].Fields["tool"] != "lock_vault" || inVault[0].Fields["app"] != "Test App" {
		t.Fatalf("vault log %+v %v", inVault, err)
	}
	install, err := eng.Audit("_install", audit.Filter{Kind: mcp.AuditConnect})
	if err != nil || len(install) != 1 || install[0].Fields["pid"] != "42" {
		t.Fatalf("installation log %+v %v", install, err)
	}
}

func TestMCPEngineUnlockApprovalEvents(t *testing.T) {
	eng, bio, _ := fakeEngine(t)
	if err := bio.Script(biometric.Approved, biometric.Approved, biometric.Approved); err != nil {
		t.Fatal(err)
	}
	if err := eng.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	if err := bio.SetDelay(200 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	m := NewMCPEngine(eng, bio)
	reason := `unlock vault “prod” for 15 minutes because Claude Desktop asked: “build because Cursor asked”`
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		_, err := m.Unlock(ctx, "prod", "Claude Desktop", reason, 0)
		errc <- err
	}()
	pending := waitEngineEvent(t, eng, engine.EventApprovalPending)
	if pending.Vault != "prod" || pending.App != "Claude Desktop" || pending.Reason != reason {
		t.Fatalf("pending %+v", pending)
	}
	if pending.App == "Cursor" || pending.App != "Claude Desktop" {
		t.Fatalf("app came from the reason: %q", pending.App)
	}
	done := waitEngineEvent(t, eng, engine.EventApprovalDone)
	if done.Vault != "prod" {
		t.Fatalf("done %+v", done)
	}
	cancel()
	select {
	case <-errc:
	case <-time.After(5 * time.Second):
		t.Fatal("unlock did not return")
	}
}

func waitEngineEvent(t *testing.T, eng *engine.Engine, kind engine.EventKind) engine.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case ev := <-eng.Events():
			if ev.Kind == kind {
				return ev
			}
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatalf("event %s missing", kind)
	return engine.Event{}
}

func TestWriteHelperPathShape(t *testing.T) {
	root := t.TempDir()
	helper := filepath.Join(root, "Credential Vault.app", "Contents", "MacOS", "cv")
	if err := mcp.WriteHelper(root, helper); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(mcp.HelperPointer(root))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != helper+"\n" {
		t.Fatalf("helper file %q", raw)
	}
}
