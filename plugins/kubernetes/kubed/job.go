package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

const jobTimeout = 60 * time.Second

// jobState is the last slow action kubed ran. plugin.wasm polls it when a
// notify was missed, and the control connection also receives a notification
// when the job finishes.
type jobState struct {
	Busy   bool            `json:"busy"`
	Kind   string          `json:"kind,omitempty"`
	Error  string          `json:"error,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

type pendingJob struct {
	kind string
	from string
	ids  []string
	raw  string
	name string
}

type jobHub struct {
	mu      sync.Mutex
	cur     jobState
	pending *pendingJob
	notify  func(method string, params any)
}

func (j *jobHub) setNotify(fn func(method string, params any)) {
	j.mu.Lock()
	j.notify = fn
	j.mu.Unlock()
}

func (j *jobHub) snapshot() jobState {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := j.cur
	if len(j.cur.Result) > 0 {
		out.Result = append(json.RawMessage(nil), j.cur.Result...)
	}
	return out
}

func (j *jobHub) queue(job pendingJob) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.cur.Busy || j.pending != nil {
		kind := j.cur.Kind
		if kind == "" && j.pending != nil {
			kind = j.pending.kind
		}
		return fmt.Errorf("a %s job is already running", kind)
	}
	j.pending = &job
	j.cur = jobState{Busy: true, Kind: job.kind}
	return nil
}

func (j *jobHub) takePending() *pendingJob {
	j.mu.Lock()
	defer j.mu.Unlock()
	p := j.pending
	j.pending = nil
	return p
}

func (j *jobHub) finish(kind string, result any, err error) {
	var raw json.RawMessage
	if result != nil {
		b, mErr := json.Marshal(result)
		if mErr == nil {
			raw = b
		}
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	j.mu.Lock()
	j.cur = jobState{Busy: false, Kind: kind, Error: msg, Result: raw}
	fn := j.notify
	j.mu.Unlock()
	if fn == nil {
		return
	}
	params := map[string]any{"kind": kind}
	if msg != "" {
		params["error"] = msg
	}
	if result != nil {
		params["result"] = result
	}
	fn(kind+"Done", params)
}

// queueDiscover starts a discovery from every provider, or only from
// params.from (a provider plugin id).
func (d *daemon) queueDiscover(params json.RawMessage) error {
	var p struct {
		From string `json:"from"`
	}
	if len(params) > 0 && string(params) != "null" {
		if err := json.Unmarshal(params, &p); err != nil {
			return fmt.Errorf("invalid params")
		}
	}
	return d.jobs.queue(pendingJob{kind: "discover", from: p.From})
}

func (d *daemon) queueAdd(params json.RawMessage) error {
	var p struct {
		IDs []string `json:"ids"`
	}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &p); err != nil {
			return fmt.Errorf("invalid params")
		}
	}
	if len(p.IDs) == 0 {
		return fmt.Errorf("ids is empty")
	}
	return d.jobs.queue(pendingJob{kind: "add", ids: p.IDs})
}

func (d *daemon) queueImport(params json.RawMessage) error {
	var p struct {
		ContentBase64 string `json:"contentBase64"`
		Name          string `json:"name"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return fmt.Errorf("invalid params")
	}
	if p.ContentBase64 == "" {
		return fmt.Errorf("contentBase64 is empty")
	}
	return d.jobs.queue(pendingJob{kind: "import", raw: p.ContentBase64, name: p.Name})
}

func (d *daemon) runPendingJob() {
	job := d.jobs.takePending()
	if job == nil {
		return
	}
	go func() {
		switch job.kind {
		case "discover":
			d.runDiscover(job.from)
		case "add":
			d.runAdd(job.ids)
		case "import":
			d.runImport(job.raw, job.name)
		default:
			d.jobs.finish(job.kind, nil, fmt.Errorf("unknown job %s", job.kind))
		}
	}()
}

func (d *daemon) runDiscover(from string) {
	ctx, cancel := context.WithTimeout(context.Background(), jobTimeout)
	defer cancel()
	result := discover(ctx, d.integ, from, d.store.sourceIDs())
	d.remember(result)
	d.jobs.finish("discover", result, nil)
}

// remember keeps what the providers listed, so add fetches only those.
func (d *daemon) remember(r discoverResult) {
	d.foundMu.Lock()
	defer d.foundMu.Unlock()
	if d.found == nil {
		d.found = map[string]discovered{}
	}
	for _, c := range r.Clusters {
		d.found[c.ID] = c
	}
}

func (d *daemon) listed(id string) (discovered, bool) {
	d.foundMu.Lock()
	defer d.foundMu.Unlock()
	c, ok := d.found[id]
	return c, ok
}

func (d *daemon) runAdd(ids []string) {
	ctx, cancel := context.WithTimeout(context.Background(), jobTimeout)
	defer cancel()
	result, err := d.addClusters(ctx, ids)
	d.jobs.finish("add", result, err)
}

func (d *daemon) runImport(content, name string) {
	ctx, cancel := context.WithTimeout(context.Background(), jobTimeout)
	defer cancel()
	result, err := d.importKubeconfig(ctx, content, name)
	d.jobs.finish("import", result, err)
}
