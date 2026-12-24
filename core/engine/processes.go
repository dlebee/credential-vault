package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/guest/agent"
)

// Process states.
const (
	ProcRunning    = "running"
	ProcStarting   = "starting"
	ProcRestarting = "restarting"
	ProcStopped    = "stopped"
	ProcFailed     = "failed"
)

// Process kinds: the vault's own services, each plugin's plugin.wasm on
// the Mac, and each plugin daemon inside the vault.
const (
	KindService = "service"
	KindWasm    = "wasm"
	KindDaemon  = "daemon"
)

// recentRestart is how long a restart keeps a running daemon flagged.
const recentRestart = 5 * time.Minute

// Process is one row of a vault's task manager.
type Process struct {
	Kind     string           `json:"kind"`
	Name     string           `json:"name"`
	Plugin   string           `json:"plugin,omitempty"`
	State    string           `json:"state"`
	PID      int              `json:"pid,omitempty"`
	Since    time.Time        `json:"since,omitempty"`
	Restarts int              `json:"restarts"`
	LastExit string           `json:"lastExit,omitempty"`
	Detail   string           `json:"detail,omitempty"`
	Logs     []agent.LogEntry `json:"logs,omitempty"`
	// Problem is set when this row needs the person's attention: it has
	// stopped, failed, or restarted in the last few minutes.
	Problem string `json:"problem,omitempty"`
}

// ProcessList is a vault's task manager.
type ProcessList struct {
	Vault     string    `json:"vault"`
	Open      bool      `json:"open"`
	Checked   time.Time `json:"checked"`
	Processes []Process `json:"processes"`
	// Problem is the first row's problem, for the vault page's banner.
	Problem string `json:"problem,omitempty"`
}

// Processes lists what runs for one vault: its machine, agent, daemon
// supervisor and the app's connection relay; each plugin's plugin.wasm;
// and each plugin daemon inside the vault. A locked vault lists nothing.
func (e *Engine) Processes(ctx context.Context, vault string) (ProcessList, error) {
	if e == nil {
		return ProcessList{}, errors.New("engine: nil engine")
	}
	now := time.Now()
	out := ProcessList{Vault: vault, Checked: now, Processes: []Process{}}
	e.mu.Lock()
	sess := e.open[vault]
	var machine vm.Machine
	var started time.Time
	type wasmRow struct {
		id      string
		running bool
		started time.Time
	}
	var wasms []wasmRow
	startErrs := map[string]string{}
	starting := map[string]bool{}
	if sess != nil {
		machine = sess.machine
		started = sess.started
		for id, p := range sess.plugins {
			wasms = append(wasms, wasmRow{id: id, running: p.wasm != nil && !p.stopped, started: p.started})
		}
		for id, msg := range sess.startErrs {
			startErrs[id] = msg
		}
		for id := range sess.starting {
			starting[id] = true
		}
	}
	e.mu.Unlock()
	if sess == nil {
		return out, nil
	}
	out.Open = true

	// The machine.
	mrow := Process{Kind: KindService, Name: "Vault machine", State: ProcRunning, Since: started, Detail: "the Linux VM that holds the vault's encrypted disk"}
	if st := machine.State(); st != vm.Running {
		mrow.State = ProcStopped
		mrow.Detail = "the VM is " + string(st)
	}
	out.Processes = append(out.Processes, mrow)

	// The agent and the supervisor, from one status call.
	actx, cancel := context.WithTimeout(ctx, 3*time.Second)
	t0 := time.Now()
	st, aerr := e.processStatus(actx, machine)
	took := time.Since(t0)
	cancel()
	arow := Process{Kind: KindService, Name: "Vault agent", State: ProcRunning, Since: started}
	srow := Process{Kind: KindService, Name: "Daemon supervisor", State: ProcRunning, Since: started}
	if aerr != nil {
		arow.State = ProcStopped
		arow.Detail = "not answering: " + aerr.Error()
		srow.State = ProcStopped
		srow.Detail = "unknown while the agent does not answer"
	} else {
		arow.Detail = fmt.Sprintf("answered in %d ms", took.Milliseconds())
		n := "daemons"
		if len(st.Daemons) == 1 {
			n = "daemon"
		}
		srow.Detail = fmt.Sprintf("%d %s; restarts any that exit", len(st.Daemons), n)
	}
	out.Processes = append(out.Processes, arow, srow)

	// The app's relay for this vault's channels.
	rs := e.channels.Stats(vault)
	out.Processes = append(out.Processes, Process{
		Kind:   KindService,
		Name:   "Connection relay",
		State:  ProcRunning,
		Since:  started,
		Detail: fmt.Sprintf("%d of %d connections open from "+device.This+", over %d streams", rs.Open, rs.Max, rs.Streams),
	})

	// plugin.wasm per installed plugin.
	recs, _ := e.installer.Installed(vault)
	seen := map[string]bool{}
	for _, w := range wasms {
		seen[w.id] = true
		row := Process{Kind: KindWasm, Name: w.id + " (plugin.wasm)", Plugin: w.id, State: ProcRunning, Since: w.started}
		if !w.running {
			row.State = ProcStopped
		}
		out.Processes = append(out.Processes, row)
	}
	for _, r := range recs {
		if seen[r.ID] {
			continue
		}
		row := Process{Kind: KindWasm, Name: r.ID + " (plugin.wasm)", Plugin: r.ID, State: ProcStopped}
		if starting[r.ID] {
			row.State = ProcStarting
			row.Detail = "starting"
		} else if msg := startErrs[r.ID]; msg != "" {
			row.State = ProcFailed
			row.Detail = "did not start: " + msg
		}
		out.Processes = append(out.Processes, row)
	}

	// Daemons inside the vault.
	for _, d := range st.Daemons {
		row := Process{
			Kind:     KindDaemon,
			Name:     d.Name,
			Plugin:   d.Plugin,
			State:    ProcRunning,
			PID:      d.PID,
			Since:    d.Since,
			Restarts: d.Restarts,
			LastExit: d.LastExit,
			Logs:     d.Logs,
		}
		if !d.Running {
			row.State = ProcRestarting
			if d.LastExit == "" {
				row.State = ProcStopped
			}
		}
		out.Processes = append(out.Processes, row)
	}

	sortProcesses(out.Processes)
	for i := range out.Processes {
		p := &out.Processes[i]
		p.Problem = ProcessProblem(*p, now)
		if p.Problem != "" && out.Problem == "" {
			out.Problem = p.Problem
		}
	}
	return out, nil
}

func (e *Engine) processStatus(ctx context.Context, m vm.Machine) (agent.Status, error) {
	c, err := e.dialAgent(ctx, m)
	if err != nil {
		return agent.Status{}, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	return e.agentStatus(c)
}

// ProcessProblem says why a row needs attention, or "".
func ProcessProblem(p Process, now time.Time) string {
	what := p.Name
	if p.Kind == KindDaemon && p.Plugin != "" {
		what = p.Plugin + "'s " + p.Name
	}
	switch p.State {
	case ProcStopped:
		return what + " has stopped"
	case ProcFailed:
		return what + " did not start"
	case ProcRestarting:
		if p.LastExit != "" {
			return what + " crashed (" + p.LastExit + ") and is restarting"
		}
		return what + " is restarting"
	}
	if p.Restarts > 0 && !p.Since.IsZero() && now.Sub(p.Since) < recentRestart {
		if p.Restarts == 1 {
			return what + " restarted after a crash"
		}
		return fmt.Sprintf("%s has restarted %d times", what, p.Restarts)
	}
	return ""
}

// sortProcesses keeps services first, then plugin.wasm, then daemons, each
// group by plugin and name.
func sortProcesses(ps []Process) {
	rank := map[string]int{KindService: 0, KindWasm: 1, KindDaemon: 2}
	sort.SliceStable(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		if rank[a.Kind] != rank[b.Kind] {
			return rank[a.Kind] < rank[b.Kind]
		}
		if a.Kind == KindService {
			return false
		}
		if a.Plugin != b.Plugin {
			return a.Plugin < b.Plugin
		}
		return a.Name < b.Name
	})
}
