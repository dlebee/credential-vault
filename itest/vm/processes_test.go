//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
)

// The task manager on a real vault: its services run, Kubernetes'
// plugin.wasm runs on the Mac and kubed runs inside the vault.
func TestProcessesInRealVault(t *testing.T) {
	buildOfficialPlugins(t)
	h := NewHarness(t)
	vault := "vprocs"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, "kubernetes")
	var list engine.ProcessList
	deadline := time.Now().Add(30 * time.Second)
	for {
		var err error
		list, err = h.Engine.Processes(context.Background(), vault)
		if err != nil {
			t.Fatal(err)
		}
		kubed := false
		for _, p := range list.Processes {
			if p.Kind == engine.KindDaemon && p.Plugin == "kubernetes" && p.Name == "kubed" && p.State == engine.ProcRunning && p.PID > 0 {
				kubed = true
			}
		}
		if kubed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no running kubed: %+v", list.Processes)
		}
		time.Sleep(500 * time.Millisecond)
	}
	for _, p := range list.Processes {
		t.Logf("%-8s %-28s %-10s pid=%d restarts=%d %s", p.Kind, p.Name, p.State, p.PID, p.Restarts, p.Detail)
		if p.Kind == engine.KindService && p.State != engine.ProcRunning {
			t.Fatalf("service %s is %s", p.Name, p.State)
		}
	}
	if list.Problem != "" {
		t.Fatalf("problem on a healthy vault: %s", list.Problem)
	}
}
