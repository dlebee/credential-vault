//go:build fakes

package engine_test

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
)

// The task manager lists the vault's services, each plugin.wasm and each
// daemon; a locked vault lists nothing; a daemon that crashes shows up as
// a problem for the vault page's banner.
func TestProcessesListsServicesWasmAndDaemons(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	var list engine.ProcessList
	waitUntil(t, func() bool {
		var err error
		list, err = h.eng.Processes(context.Background(), "prod")
		if err != nil {
			t.Fatal(err)
		}
		return len(byKind(list, engine.KindDaemon)) > 0
	})
	if !list.Open || list.Problem != "" {
		t.Fatalf("open %v problem %q", list.Open, list.Problem)
	}
	names := map[string]bool{}
	for _, p := range byKind(list, engine.KindService) {
		names[p.Name] = true
		if p.State != engine.ProcRunning {
			t.Fatalf("service %s is %s: %s", p.Name, p.State, p.Detail)
		}
	}
	for _, want := range []string{"Vault machine", "Vault agent", "Daemon supervisor", "Connection relay"} {
		if !names[want] {
			t.Fatalf("no %s in %+v", want, list.Processes)
		}
	}
	wasm := byKind(list, engine.KindWasm)
	if len(wasm) != 1 || wasm[0].Plugin != "hello" || wasm[0].State != engine.ProcRunning || wasm[0].Since.IsZero() {
		t.Fatalf("wasm rows %+v", wasm)
	}
	for _, d := range byKind(list, engine.KindDaemon) {
		if d.Plugin != "hello" || d.State != engine.ProcRunning || d.PID == 0 {
			t.Fatalf("daemon row %+v", d)
		}
	}
	if !strings.Contains(list.Processes[0].Name, "machine") {
		t.Fatalf("services are not first: %+v", list.Processes[0])
	}

	// Kill the daemon (a process this test's fake vault started): the
	// supervisor restarts it and the list flags it for the banner.
	d := byKind(list, engine.KindDaemon)[0]
	if p, err := os.FindProcess(d.PID); err != nil {
		t.Fatal(err)
	} else if err := p.Kill(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		list, _ = h.eng.Processes(context.Background(), "prod")
		for _, p := range byKind(list, engine.KindDaemon) {
			if p.Name == d.Name && p.Restarts >= 1 && p.State == engine.ProcRunning && p.PID != d.PID {
				return true
			}
		}
		return false
	})
	if !strings.Contains(list.Problem, "hello's "+d.Name+" restarted after a crash") {
		t.Fatalf("problem %q", list.Problem)
	}
	// The supervisor left the exit in the daemon's log.
	killed := "signal: killed"
	if runtime.GOOS == "windows" {
		killed = "exit status 1"
	}
	logged := false
	for _, p := range byKind(list, engine.KindDaemon) {
		for _, l := range p.Logs {
			if strings.Contains(l.Text, "[supervisor] "+d.Name+" exited ("+killed+")") {
				logged = true
			}
		}
	}
	if !logged {
		t.Fatalf("no supervisor exit line in %+v", byKind(list, engine.KindDaemon))
	}

	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	list, err := h.eng.Processes(context.Background(), "prod")
	if err != nil || list.Open || len(list.Processes) != 0 {
		t.Fatalf("locked: %+v %v", list, err)
	}
}

func TestProcessProblems(t *testing.T) {
	now := time.Now()
	cases := []struct {
		p    engine.Process
		want string
	}{
		{engine.Process{Kind: engine.KindDaemon, Plugin: "kubernetes", Name: "kubed", State: engine.ProcRestarting, LastExit: "exit status 2"}, "kubernetes's kubed crashed (exit status 2) and is restarting"},
		{engine.Process{Kind: engine.KindService, Name: "Vault agent", State: engine.ProcStopped}, "Vault agent has stopped"},
		{engine.Process{Kind: engine.KindWasm, Name: "git (plugin.wasm)", State: engine.ProcFailed}, "git (plugin.wasm) did not start"},
		{engine.Process{Kind: engine.KindDaemon, Plugin: "git", Name: "proxy", State: engine.ProcRunning, Restarts: 3, Since: now.Add(-time.Minute)}, "git's proxy has restarted 3 times"},
		{engine.Process{Kind: engine.KindDaemon, Plugin: "git", Name: "proxy", State: engine.ProcRunning, Restarts: 3, Since: now.Add(-time.Hour)}, ""},
	}
	for _, c := range cases {
		if got := engine.ProcessProblem(c.p, now); got != c.want {
			t.Fatalf("%+v: got %q want %q", c.p, got, c.want)
		}
	}
}

func byKind(l engine.ProcessList, kind string) []engine.Process {
	var out []engine.Process
	for _, p := range l.Processes {
		if p.Kind == kind {
			out = append(out, p)
		}
	}
	return out
}
