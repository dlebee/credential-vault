package kubernetes_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/dlebee/credential-vault/core/promptwords"
	"github.com/dlebee/credential-vault/core/wasmhost"
	"github.com/dlebee/credential-vault/spec/components"
	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestPluginWasm(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)

	h := newFakeHost()
	p := loadPlugin(t, wasm, h.handle)
	startPlugin(t, p)

	view := uiCall(t, p, protocol.UIParams{Kind: protocol.UIOpen})
	mustTree(t, view, "home")
	if !strings.Contains(string(view), "Add clusters") || !strings.Contains(string(view), "kubectl 1.39.2") {
		t.Fatalf("home view %s", view)
	}

	view = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-clusters"})
	mustTree(t, view, "busy")
	if !strings.Contains(string(view), "Asking the plugins") || !strings.Contains(string(view), `"progress"`) {
		t.Fatalf("busy view %s", view)
	}
	if !h.called("discover") {
		t.Fatalf("discover not called: %v", h.methods())
	}

	view = uiCall(t, p, protocol.UIParams{
		Kind:   protocol.UINotify,
		Name:   "discoverDone",
		Params: discoverNotify(),
	})
	mustTree(t, view, "add")
	if !strings.Contains(string(view), "Cloud · Account A") || !strings.Contains(string(view), "1 listed cluster already in prod") {
		t.Fatalf("picker groups %s", view)
	}

	// One searchable table with checkboxes; long cluster ids stay out of it.
	if !strings.Contains(string(view), `"add-table"`) || !strings.Contains(string(view), `"select":"many"`) || strings.Contains(string(view), "sub-a:rg-prod") {
		t.Fatalf("picker table %s", view)
	}

	h.resetCalls()
	picked, err := protocol.NewStringsValue([]string{"cloud-cli|sub-a:rg-prod:cloud-prod"})
	if err != nil {
		t.Fatal(err)
	}
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UISelect, ID: "add-table", Rows: []string{"c0"}})
	_ = picked
	view = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-picked"})
	mustTree(t, view, "busy add")
	if !strings.Contains(string(view), "Adding 1 cluster") {
		t.Fatalf("add busy %s", view)
	}
	if got := h.lastParams("addClusters"); !strings.Contains(got, "cloud-cli|sub-a:rg-prod:cloud-prod") {
		t.Fatalf("addClusters params %s", got)
	}

	h.addCluster("cloud-prod", "Cloud · Account A · eastus", "1.29.7")
	view = uiCall(t, p, protocol.UIParams{
		Kind:   protocol.UINotify,
		Name:   "addDone",
		Params: json.RawMessage(`{"kind":"add","result":{"added":[{"name":"cloud-prod","host":"cloud-prod.example.com"}]}}`),
	})
	mustTree(t, view, "after add")
	if !strings.Contains(string(view), "cloud-prod") {
		t.Fatalf("cluster missing %s", view)
	}
	if h.askCount() != 1 {
		t.Fatalf("askHost count %d", h.askCount())
	}
	if !h.called("exportConfig") || !h.exported("kube/prod.config") {
		t.Fatalf("export after add calls=%v exports=%v", h.methods(), h.exportNames())
	}

	h.resetCalls()
	fileBody := base64.StdEncoding.EncodeToString([]byte("apiVersion: v1\nkind: Config\n"))
	view = uiCall(t, p, protocol.UIParams{
		Kind:          protocol.UIFile,
		ID:            "import-kubeconfig",
		Name:          "lab.kubeconfig",
		ContentBase64: &fileBody,
	})
	mustTree(t, view, "busy import")
	if !strings.Contains(string(view), "Importing kubeconfig") {
		t.Fatalf("import busy %s", view)
	}
	if !h.called("importKubeconfig") {
		t.Fatalf("importKubeconfig not called: %v", h.methods())
	}
	h.addCluster("imported", "Imported", "")
	view = uiCall(t, p, protocol.UIParams{
		Kind:   protocol.UINotify,
		Name:   "importDone",
		Params: json.RawMessage(`{"kind":"import","result":{"added":[{"name":"imported","host":"imported.example.com"}]}}`),
	})
	mustTree(t, view, "after import")
	if h.askCount() != 1 {
		t.Fatalf("import askHost %d", h.askCount())
	}
	if !h.called("exportConfig") || !h.exported("kube/prod.config") {
		t.Fatalf("export after import calls=%v exports=%v", h.methods(), h.exportNames())
	}

	h.resetCalls()
	h.mu.Lock()
	promptsBefore := h.prompts
	h.mu.Unlock()
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UISelect, ID: "clusters", Rows: []string{"cloud-prod"}})
	view = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "remove-clusters"})
	mustTree(t, view, "remove")
	if got := h.lastParams("removeClusters"); !strings.Contains(got, "cloud-prod") {
		t.Fatalf("removeClusters params %s calls %v", got, h.methods())
	}
	if !h.called("exportConfig") {
		t.Fatalf("export after remove %v", h.methods())
	}
	// The removed cluster's address loses its rule, with no prompt.
	h.mu.Lock()
	dropped, prompts := strings.Join(h.dropped, ","), h.prompts
	h.mu.Unlock()
	if dropped != "cloud-prod.example.com:443" {
		t.Fatalf("dropHosts %q", dropped)
	}
	if prompts != promptsBefore {
		t.Fatalf("removing asked Touch ID: %d prompts, was %d", prompts, promptsBefore)
	}

	view = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "cancel-add"})
	mustTree(t, view, "cancel")

	merge, _ := json.Marshal(protocol.MergeParams{Files: map[string]string{
		"prod": base64.StdEncoding.EncodeToString([]byte("apiVersion: v1\nkind: Config\nclusters:\n- name: prod/cloud-prod\n  cluster:\n    server: https://127.0.0.1:1/cloud-prod\ncontexts:\n- name: prod/cloud-prod\n  context:\n    cluster: prod/cloud-prod\n    user: prod/cloud-prod\nusers:\n- name: prod/cloud-prod\n  user:\n    client-certificate: /tmp/c.pem\ncurrent-context: prod/cloud-prod\n")),
		"dev":  base64.StdEncoding.EncodeToString([]byte("apiVersion: v1\nkind: Config\nclusters:\n- name: dev/doks-lab\n  cluster:\n    server: https://127.0.0.1:2/doks-lab\ncontexts:\n- name: dev/doks-lab\n  context:\n    cluster: dev/doks-lab\n    user: dev/doks-lab\nusers:\n- name: dev/doks-lab\n  user:\n    client-certificate: /tmp/c.pem\ncurrent-context: dev/doks-lab\n")),
	}})
	merged, err := p.Call(context.Background(), protocol.MethodMerge, merge)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	var mergeRes protocol.MergeResult
	if err := json.Unmarshal(merged, &mergeRes); err != nil {
		t.Fatal(err)
	}
	body, err := protocol.DecodeContent(mergeRes.ContentBase64)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "prod/cloud-prod") || !strings.Contains(string(body), "dev/doks-lab") {
		t.Fatalf("merged %s", body)
	}

	if _, err := p.Call(context.Background(), protocol.MethodStop, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("stop: %v", err)
	}
}

func TestPluginWasmJobAppliedOnce(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	h := newFakeHost()
	p := loadPlugin(t, wasm, h.handle)
	startPlugin(t, p)

	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-clusters"})
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UINotify, Name: "discoverDone", Params: discoverNotify()})
	picked, err := protocol.NewStringsValue([]string{"cloud-cli|sub-a:rg-prod:cloud-prod"})
	if err != nil {
		t.Fatal(err)
	}
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UISelect, ID: "add-table", Rows: []string{"c0"}})
	_ = picked
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-picked"})

	h.addCluster("cloud-prod", "Cloud · Account A · eastus", "1.29.7")
	h.setJobStatus(map[string]any{
		"busy": false,
		"kind": "add",
		"result": map[string]any{
			"added": []map[string]string{{"name": "cloud-prod", "host": "cloud-prod.example.com"}},
		},
	})
	h.resetCalls()

	view := uiCall(t, p, protocol.UIParams{Kind: protocol.UIOpen})
	mustTree(t, view, "open finished add")
	if h.askCount() != 1 {
		t.Fatalf("askHost count after open: %d", h.askCount())
	}

	view = uiCall(t, p, protocol.UIParams{
		Kind:   protocol.UINotify,
		Name:   "addDone",
		Params: json.RawMessage(`{"kind":"add","result":{"added":[{"name":"cloud-prod","host":"cloud-prod.example.com"}]}}`),
	})
	mustTree(t, view, "notify after open")
	if h.askCount() != 1 {
		t.Fatalf("askHost count after open+notify: %d", h.askCount())
	}
	if h.called("removeClusters") {
		t.Fatalf("removeClusters after open+notify: %v", h.methods())
	}
	if !strings.Contains(string(view), "cloud-prod") {
		t.Fatalf("cluster missing after open+notify %s", view)
	}
}

func TestPluginWasmStrayAddDone(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	h := newFakeHost()
	p := loadPlugin(t, wasm, h.handle)
	startPlugin(t, p)
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIOpen})
	h.resetCalls()

	view := uiCall(t, p, protocol.UIParams{
		Kind:   protocol.UINotify,
		Name:   "addDone",
		Params: json.RawMessage(`{"kind":"add","result":{"added":[{"name":"cloud-prod","host":"cloud-prod.example.com"}]}}`),
	})
	mustTree(t, view, "stray addDone")
	if h.askCount() != 0 {
		t.Fatalf("stray addDone askHost count %d", h.askCount())
	}
	if h.called("removeClusters") {
		t.Fatalf("stray addDone removeClusters %v", h.methods())
	}
}

func TestPluginWasmAskHostDeclined(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	h := newFakeHost()
	h.declineAsk = true
	p := loadPlugin(t, wasm, h.handle)
	startPlugin(t, p)
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-clusters"})
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UINotify, Name: "discoverDone", Params: discoverNotify()})
	picked, err := protocol.NewStringsValue([]string{"cloud-cli|sub-a:rg-prod:cloud-prod"})
	if err != nil {
		t.Fatal(err)
	}
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UISelect, ID: "add-table", Rows: []string{"c0"}})
	_ = picked
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-picked"})
	h.addCluster("cloud-prod", "Cloud", "1.29")
	h.resetCalls()
	view := uiCall(t, p, protocol.UIParams{
		Kind:   protocol.UINotify,
		Name:   "addDone",
		Params: json.RawMessage(`{"kind":"add","result":{"added":[{"name":"cloud-prod","host":"cloud-prod.example.com"}]}}`),
	})
	mustTree(t, view, "askHost declined")
	if got := h.lastParams("removeClusters"); !strings.Contains(got, "cloud-prod") {
		t.Fatalf("declined remove %s calls %v", got, h.methods())
	}
	if !strings.Contains(string(view), "declined") && !strings.Contains(string(view), "askHost") {
		t.Fatalf("declined error missing %s", view)
	}
}

// A long list may be asked in parts. When a later part is refused, the
// clusters whose address an earlier part allowed are kept and only the
// others are taken out.
func TestPluginWasmAskHostsPartial(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	h := newFakeHost()
	h.declineAsk = true
	h.partialAdded = []string{"cloud-prod.example.com:443"}
	p := loadPlugin(t, wasm, h.handle)
	startPlugin(t, p)
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-clusters"})
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UINotify, Name: "discoverDone", Params: discoverNotify()})
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UISelect, ID: "add-table", Rows: []string{"c0", "c1"}})
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-picked"})
	h.addCluster("cloud-prod", "Cloud · Account A", "1.29")
	h.addCluster("cloud-staging", "Cloud · Account B", "1.39")
	h.resetCalls()

	view := uiCall(t, p, protocol.UIParams{
		Kind: protocol.UINotify,
		Name: "addDone",
		Params: json.RawMessage(`{"kind":"add","result":{"added":[
			{"name":"cloud-prod","host":"CLOUD-prod.example.com"},
			{"name":"cloud-staging","host":"cloud-staging.example.com"}
		]}}`),
	})
	mustTree(t, view, "partly approved")
	got := strings.Join(h.allParams("removeClusters"), " ")
	if strings.Contains(got, "cloud-prod") || !strings.Contains(got, "cloud-staging") {
		t.Fatalf("removeClusters %q, want only cloud-staging", got)
	}
	if !strings.Contains(string(view), "dropped cloud-staging") {
		t.Fatalf("partial decline not shown %s", view)
	}
}

// Every new cluster address is approved with one Touch ID. Declining it
// takes all the new clusters out again.
func TestPluginWasmAskHostsOnePrompt(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	h := newFakeHost()
	h.declineHosts = map[string]bool{"cloud-prod.example.com": true}
	p := loadPlugin(t, wasm, h.handle)
	startPlugin(t, p)
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-clusters"})
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UINotify, Name: "discoverDone", Params: discoverNotify()})
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UISelect, ID: "add-table", Rows: []string{"c0", "c1"}})
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-picked"})
	if got := h.lastParams("addClusters"); !strings.Contains(got, "cloud-staging") || !strings.Contains(got, "cloud-prod") {
		t.Fatalf("addClusters params %s", got)
	}
	h.addCluster("cloud-prod", "Cloud · Account A", "1.29")
	h.addCluster("cloud-staging", "Cloud · Account B", "1.39")
	h.resetCalls()

	view := uiCall(t, p, protocol.UIParams{
		Kind: protocol.UINotify,
		Name: "addDone",
		Params: json.RawMessage(`{"kind":"add","result":{"added":[
			{"name":"cloud-prod","host":"cloud-prod.example.com"},
			{"name":"cloud-staging","host":"cloud-staging.example.com"}
		]}}`),
	})
	mustTree(t, view, "one prompt declined")
	h.mu.Lock()
	prompts := h.prompts
	h.mu.Unlock()
	if prompts != 1 || h.askCount() != 2 {
		t.Fatalf("prompts %d, hosts asked %v", prompts, h.askHosts())
	}
	got := strings.Join(h.allParams("removeClusters"), " ")
	if !strings.Contains(got, "cloud-prod") || !strings.Contains(got, "cloud-staging") {
		t.Fatalf("declined clusters not removed %s calls %v", got, h.methods())
	}
	if !strings.Contains(string(view), "dropped") {
		t.Fatalf("decline not shown %s", view)
	}
}

func TestPluginWasmStatusViews(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)

	cases := []struct {
		name   string
		status map[string]any
		err    error
		want   string
		click  string
		noFix  bool
	}{
		{
			name:   "kubectl missing",
			status: map[string]any{"text": "kubectl is not installed · 0 clusters in prod", "level": "error"},
			want:   "kubectl is not installed",
			click:  "fix-kubectl",
		},
		{
			// A cluster's sign-in is another plugin's: the line shows that
			// plugin's reason as kubed gave it, and offers no fix of its own.
			name:   "sign-in problem",
			status: map[string]any{"text": "kubectl 1.39.2 · 1 clusters in prod · cloud-prod: cloud-login is missing: add it from the Cloud CLI tab", "level": "warning"},
			want:   "cloud-prod: cloud-login is missing: add it from the Cloud CLI tab",
			noFix:  true,
		},
		{
			name: "daemon error",
			err:  errUnexpected("kubed", "status"),
			want: "unexpected",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newFakeHost()
			h.status = tc.status
			h.statusErr = tc.err
			p := loadPlugin(t, wasm, h.handle)
			startPlugin(t, p)
			view := uiCall(t, p, protocol.UIParams{Kind: protocol.UIOpen})
			mustTree(t, view, tc.name)
			if !strings.Contains(string(view), tc.want) {
				t.Fatalf("%s view %s", tc.name, view)
			}
			if tc.noFix && strings.Contains(string(view), "fixId") {
				t.Fatalf("%s offers a fix button: %s", tc.name, view)
			}
			if tc.click != "" {
				h.resetCalls()
				view = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: tc.click})
				mustTree(t, view, tc.click)
				if !h.called("status") {
					t.Fatalf("%s did not refresh: %v", tc.click, h.methods())
				}
			}
		})
	}
}

type fakeHost struct {
	mu           sync.Mutex
	calls        []string
	params       map[string][]string
	exports      []string
	asks         []string
	reasons      []string // the words of each askHosts call
	prompts      int
	clusters     []map[string]any
	status       map[string]any
	statusErr    error
	declineAsk   bool
	declineHosts map[string]bool
	// partialAdded, when set, makes a declined askHosts report these
	// hosts as allowed by parts approved before the refusal.
	partialAdded []string
	// alreadyAllowed are addresses (host:port) the vault may reach
	// already: asking for one shows nothing and adds nothing.
	alreadyAllowed map[string]bool
	// ownRules are those of alreadyAllowed that this plugin asked for
	// itself: dropHosts takes only these away.
	ownRules    map[string]bool
	jobStatus   map[string]any
	dropped     []string
	mac         string // the macHookup state: on or off
	before      bool   // the app is from before each vault had its own switch
	dropPrompts int
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		params: map[string][]string{},
		status: map[string]any{"text": "kubectl 1.39.2 · 0 clusters in prod", "level": "ready"},
	}
}

func (h *fakeHost) handle(_ context.Context, req json.RawMessage) (json.RawMessage, error) {
	msg, err := protocol.Decode(req)
	if err != nil {
		return nil, err
	}
	switch msg.Kind() {
	case protocol.KindNotification:
		return nil, nil
	case protocol.KindRequest:
		got, err := msg.Request()
		if err != nil {
			return nil, err
		}
		switch got.Method {
		case protocol.MethodDaemon:
			params, err := got.DecodeDaemon()
			if err != nil {
				return nil, err
			}
			if params.Daemon != "kubed" {
				return nil, errUnexpected("daemon", params.Daemon)
			}
			h.mu.Lock()
			h.calls = append(h.calls, params.Call.Method)
			h.params[params.Call.Method] = append(h.params[params.Call.Method], string(params.Call.Params))
			h.mu.Unlock()
			result, err := h.fakeKubed(params.Call.Method, params.Call.Params)
			if err != nil {
				resp, rerr := protocol.NewErrorResponse(got.ID, protocol.Error{Code: protocol.CodeInternalError, Message: err.Error()})
				if rerr != nil {
					return nil, rerr
				}
				return json.Marshal(resp)
			}
			resp, err := protocol.NewResult(got.ID, result)
			if err != nil {
				return nil, err
			}
			return json.Marshal(resp)
		case protocol.MethodStore:
			resp, err := protocol.NewResult(got.ID, map[string]string{"value": ""})
			if err != nil {
				return nil, err
			}
			return json.Marshal(resp)
		case protocol.MethodExport:
			params, err := got.DecodeExport()
			if err != nil {
				return nil, err
			}
			h.mu.Lock()
			h.exports = append(h.exports, params.Name)
			h.mu.Unlock()
			resp, err := protocol.NewResult(got.ID, json.RawMessage(`{}`))
			if err != nil {
				return nil, err
			}
			return json.Marshal(resp)
		case "macHookup":
			var params struct {
				Op string `json:"op"`
			}
			_ = json.Unmarshal(got.Params, &params)
			h.mu.Lock()
			switch params.Op {
			case "on", "off":
				h.mac = params.Op
			}
			state := h.mac
			if state == "" {
				state = "off"
			}
			answer := map[string]any{"state": state, "file": "~/.kube/config", "original": "~/.kube/config.credential-vault-original"}
			if !h.before {
				answer["perVault"] = true
			}
			h.mu.Unlock()
			resp, err := protocol.NewResult(got.ID, answer)
			if err != nil {
				return nil, err
			}
			return json.Marshal(resp)
		case "dropHosts":
			var params struct {
				Hosts []string `json:"hosts"`
			}
			_ = json.Unmarshal(got.Params, &params)
			h.mu.Lock()
			h.dropped = append(h.dropped, params.Hosts...)
			// Only a rule this plugin asked for goes.
			for _, host := range params.Hosts {
				if key := fakeAskKey(host); h.ownRules[key] {
					delete(h.alreadyAllowed, key)
				}
			}
			h.mu.Unlock()
			resp, err := protocol.NewResult(got.ID, json.RawMessage(`{"dropped":[]}`))
			if err != nil {
				return nil, err
			}
			return json.Marshal(resp)
		case "askHosts":
			var params struct {
				Hosts  []string `json:"hosts"`
				Reason string   `json:"reason"`
			}
			_ = json.Unmarshal(got.Params, &params)
			h.mu.Lock()
			pending := 0
			for _, host := range params.Hosts {
				if !h.alreadyAllowed[fakeAskKey(host)] {
					pending++
				}
			}
			if pending == 0 {
				// Every address is allowed already: nobody is asked.
				h.mu.Unlock()
				resp, err := protocol.NewResult(got.ID, json.RawMessage(`{"added":[]}`))
				if err != nil {
					return nil, err
				}
				return json.Marshal(resp)
			}
			h.prompts++
			h.reasons = append(h.reasons, params.Reason)
			decline := h.declineAsk
			for _, host := range params.Hosts {
				h.asks = append(h.asks, host)
				if h.declineHosts[host] {
					decline = true
				}
			}
			h.mu.Unlock()
			if decline {
				perr := protocol.Error{Code: protocol.CodeInternalError, Message: "askHost declined"}
				if len(h.partialAdded) > 0 {
					perr, _ = protocol.NewError(protocol.CodeInternalError, "only part allowed: askHost declined", map[string]any{"added": h.partialAdded})
				}
				resp, err := protocol.NewErrorResponse(got.ID, perr)
				if err != nil {
					return nil, err
				}
				return json.Marshal(resp)
			}
			// As the vault answers: the addresses it asked about and
			// added. One it already allowed is not asked about.
			added := []string{}
			for _, host := range params.Hosts {
				if key := fakeAskKey(host); !h.alreadyAllowed[key] {
					added = append(added, key)
				}
			}
			resp, err := protocol.NewResult(got.ID, map[string]any{"added": added})
			if err != nil {
				return nil, err
			}
			return json.Marshal(resp)
		case protocol.MethodAskHost:
			params, err := got.DecodeAskHost()
			if err != nil {
				return nil, err
			}
			h.mu.Lock()
			h.asks = append(h.asks, params.Host)
			decline := h.declineAsk || h.declineHosts[params.Host]
			h.mu.Unlock()
			if decline {
				resp, err := protocol.NewErrorResponse(got.ID, protocol.Error{Code: protocol.CodeInternalError, Message: "askHost declined"})
				if err != nil {
					return nil, err
				}
				return json.Marshal(resp)
			}
			resp, err := protocol.NewResult(got.ID, json.RawMessage(`{}`))
			if err != nil {
				return nil, err
			}
			return json.Marshal(resp)
		default:
			return nil, errUnexpected("request", got.Method)
		}
	default:
		return nil, errUnexpected("message", string(msg.Kind()))
	}
}

func (h *fakeHost) fakeKubed(method string, params json.RawMessage) (json.RawMessage, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch method {
	case "status":
		if h.statusErr != nil {
			return nil, h.statusErr
		}
		return json.Marshal(h.status)
	case "listClusters":
		return json.Marshal(map[string]any{"clusters": h.clusters})
	case "discover", "addClusters", "importKubeconfig":
		return json.Marshal(map[string]any{"started": true})
	case "jobStatus":
		if h.jobStatus != nil {
			return json.Marshal(h.jobStatus)
		}
		return json.Marshal(map[string]any{"busy": true, "kind": "discover"})
	case "removeClusters":
		var req struct {
			Names []string `json:"names"`
		}
		_ = json.Unmarshal(params, &req)
		drop := map[string]bool{}
		for _, name := range req.Names {
			drop[name] = true
		}
		kept := h.clusters[:0]
		for _, c := range h.clusters {
			if name, _ := c["name"].(string); !drop[name] {
				kept = append(kept, c)
			}
		}
		h.clusters = kept
		var unused []string
		for name := range drop {
			unused = append(unused, name+".example.com:443")
		}
		return json.Marshal(map[string]any{"removed": req.Names, "unusedHosts": unused})
	case "confirmClusters":
		var req struct {
			Names []string `json:"names"`
		}
		_ = json.Unmarshal(params, &req)
		return json.Marshal(map[string]any{"confirmed": req.Names})
	case "exportConfig":
		return json.Marshal(map[string]any{
			"name":       "kube/prod.config",
			"kubeconfig": "apiVersion: v1\nkind: Config\nclusters:\ncontexts:\nusers:\n",
		})
	default:
		return nil, errUnexpected("kubed", method)
	}
}

func (h *fakeHost) addCluster(name, where, version string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clusters = append(h.clusters, map[string]any{"name": name, "where": where, "version": version})
}

func (h *fakeHost) setJobStatus(st map[string]any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.jobStatus = st
}

func (h *fakeHost) resetCalls() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = nil
	h.params = map[string][]string{}
	h.exports = nil
	h.asks = nil
}

func (h *fakeHost) methods() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := append([]string(nil), h.calls...)
	return out
}

func (h *fakeHost) called(method string) bool {
	for _, c := range h.methods() {
		if c == method {
			return true
		}
	}
	return false
}

func (h *fakeHost) lastParams(method string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	list := h.params[method]
	if len(list) == 0 {
		return ""
	}
	return list[len(list)-1]
}

func (h *fakeHost) allParams(method string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.params[method]...)
}

func (h *fakeHost) askCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.asks)
}

func (h *fakeHost) askHosts() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.asks...)
}

func (h *fakeHost) exported(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, n := range h.exports {
		if n == name {
			return true
		}
	}
	return false
}

func (h *fakeHost) exportNames() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.exports...)
}

func discoverNotify() json.RawMessage {
	return json.RawMessage(`{"kind":"discover","result":{"clusters":[{"id":"cloud-cli|sub-a:rg-prod:cloud-prod","name":"cloud-prod","group":"Cloud · Account A","where":"Cloud · Account A · eastus","version":"1.29.7","region":"eastus","inVault":false},{"id":"cloud-cli|sub-b:rg-staging:cloud-staging","name":"cloud-staging","group":"Cloud · Account B","where":"Cloud · Account B · eastus","version":"1.39.0","region":"eastus","inVault":false},{"id":"do:doks-lab","name":"doks-lab","group":"DigitalOcean · nyc1","where":"DigitalOcean · nyc1","version":"1.30.2","region":"nyc1","inVault":true}],"notes":["Linode isn't signed in, so its clusters can't be listed."]}}`)
}

func loadPlugin(t *testing.T, wasm []byte, host wasmhost.HostHandler) *wasmhost.Plugin {
	t.Helper()
	p, err := wasmhost.Load(context.Background(), wasm, wasmhost.Limits{Host: host})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func startPlugin(t *testing.T, p *wasmhost.Plugin) {
	t.Helper()
	start, err := json.Marshal(protocol.StartParams{
		Vault: "prod",
		Channels: map[string]protocol.Channel{
			"kubectl": {
				Address: "https://127.0.0.1:41020",
				CA:      "/tmp/ca.pem",
				Cert:    "/tmp/c.pem",
				Key:     "/tmp/k.pem",
			},
		},
		Exports: "/Users/someone/.cv-test/exports/kubernetes",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Call(context.Background(), protocol.MethodStart, start); err != nil {
		t.Fatalf("start: %v", err)
	}
}

// The copy lines use the exports folder the app gives at start, not a
// guessed ~/.cv path.
func TestPluginWasmKubeconfigPath(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	h := newFakeHost()
	p := loadPlugin(t, wasm, h.handle)
	startPlugin(t, p)
	view := uiCall(t, p, protocol.UIParams{Kind: protocol.UIOpen})
	if !strings.Contains(string(view), "/Users/someone/.cv-test/exports/kubernetes/kube/prod.config") || strings.Contains(string(view), "~/.cv/exports") {
		t.Fatalf("kubeconfig path not from start: %s", view)
	}
	// Use comes first with Add clusters and the count; the table is on
	// the Clusters tab.
	v := string(view)
	// Each tab's children come before its label in the JSON.
	add, useLabel := strings.Index(v, `"add-clusters"`), strings.Index(v, `"label":"Use"`)
	remove, listLabel := strings.Index(v, `"remove-clusters"`), strings.Index(v, `"label":"Clusters (0)"`)
	if !strings.Contains(v, "No clusters in prod's kubeconfig yet") || add < 0 || !(add < useLabel && useLabel < remove && remove < listLabel) {
		t.Fatalf("buttons on the wrong tab: %s", v)
	}
}

func uiCall(t *testing.T, p *wasmhost.Plugin, ev protocol.UIParams) []byte {
	t.Helper()
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	view, err := p.Call(context.Background(), protocol.MethodUI, raw)
	if err != nil {
		t.Fatalf("ui %s %s: %v", ev.Kind, ev.ID+ev.Name, err)
	}
	return view
}

func mustTree(t *testing.T, view []byte, label string) {
	t.Helper()
	if err := components.Validate(view); err != nil {
		t.Fatalf("%s tree: %v\n%s", label, err, view)
	}
}

func requireWasip1(t *testing.T) {
	t.Helper()
	out, err := exec.Command("go", "tool", "dist", "list").Output()
	if err != nil {
		t.Skipf("GOOS=wasip1 GOARCH=wasm builds are unavailable: go tool dist list: %v", err)
	}
	if !strings.Contains(string(out), "wasip1/wasm") {
		t.Skip("GOOS=wasip1 GOARCH=wasm builds are unavailable: this toolchain does not list wasip1/wasm")
	}
}

func buildPluginWasm(t *testing.T) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "plugin.wasm")
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-buildmode=c-shared", "-o", out, ".")
	cmd.Dir = filepath.Join(moduleRoot(t), "wasm")
	cmd.Env = append(os.Environ(),
		"GOOS=wasip1",
		"GOARCH=wasm",
		"CGO_ENABLED=0",
	)
	log, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build plugin.wasm: %v\n%s", err, log)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < 4 || string(b[:4]) != "\x00asm" {
		t.Fatalf("plugin.wasm is not wasm (%d bytes)", len(b))
	}
	return b
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(1)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Dir(file)
}

type unexpected string

func (e unexpected) Error() string { return string(e) }

func errUnexpected(kind, value string) error {
	return unexpected("unexpected " + kind + " " + value)
}

// A failed add stays on screen: the refresh that follows a job note (an
// open event) must not wipe it.
func TestPluginWasmAddErrorSurvivesRefresh(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	h := newFakeHost()
	p := loadPlugin(t, wasm, h.handle)
	startPlugin(t, p)
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-clusters"})
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UINotify, Name: "discoverDone", Params: discoverNotify()})
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UISelect, ID: "add-table", Rows: []string{"c0", "c1"}})
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-picked"})
	_ = uiCall(t, p, protocol.UIParams{
		Kind:   protocol.UINotify,
		Name:   "addDone",
		Params: json.RawMessage(`{"kind":"add","error":"no cluster was added: cloud-prod: kubeconfig has no cluster server"}`),
	})
	view := uiCall(t, p, protocol.UIParams{Kind: protocol.UIOpen})
	if !strings.Contains(string(view), "kubeconfig has no cluster server") {
		t.Fatalf("add error gone after refresh: %s", view)
	}
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-clusters"})
	view = uiCall(t, p, protocol.UIParams{Kind: protocol.UIOpen})
	if strings.Contains(string(view), "kubeconfig has no cluster server") {
		t.Fatalf("old error kept after a new action: %s", view)
	}
}

// The "kubectl on this Mac" switch reads the app's hookup on open and
// asks the app to turn it on and off; the plugin never touches the file. It is
// this vault's own, or the whole Mac's in an app before 0.19.
func TestPluginWasmKubectlOnMacSwitch(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	for _, tc := range []struct {
		name    string
		before  bool
		off, on string
	}{
		{"now", false, "Off: plain kubectl does not see prod's clusters.", "On: plain kubectl sees prod's clusters while prod is open"},
		{"an earlier app", true, "Off: kubectl uses your own ~/.kube/config.", "On: ~/.kube/config is the shared kubeconfig"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFakeHost()
			h.before = tc.before
			p := loadPlugin(t, wasm, h.handle)
			startPlugin(t, p)
			view := string(uiCall(t, p, protocol.UIParams{Kind: protocol.UIOpen}))
			if !strings.Contains(view, `"id":"kube-on-mac"`) || !strings.Contains(view, tc.off) {
				t.Fatalf("no off switch: %s", view)
			}
			on, off := true, false
			view = string(uiCall(t, p, protocol.UIParams{Kind: protocol.UIToggle, ID: "kube-on-mac", On: &on}))
			if h.mac != "on" || !strings.Contains(view, tc.on) || !strings.Contains(view, "~/.kube/config.credential-vault-original") {
				t.Fatalf("on: mac=%q %s", h.mac, view)
			}
			uiCall(t, p, protocol.UIParams{Kind: protocol.UIToggle, ID: "kube-on-mac", On: &off})
			if h.mac != "off" {
				t.Fatalf("off: mac=%q", h.mac)
			}
		})
	}
}

func (h *fakeHost) lastReason() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.reasons) == 0 {
		return ""
	}
	return h.reasons[len(h.reasons)-1]
}

// The approval for a new cluster's address carries the plugin's words.
// For a cluster whose kubeconfig turns the check of the server's
// certificate off they say so first, in words the app shows as written
// and keeps when it has to cut them; the cluster's row says it too.
func TestPluginWasmApprovalSaysWhenCertificateIsNotChecked(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	h := newFakeHost()
	p := loadPlugin(t, wasm, h.handle)
	startPlugin(t, p)
	done := func(added string) string {
		t.Helper()
		_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-clusters"})
		_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UINotify, Name: "discoverDone", Params: discoverNotify()})
		_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UISelect, ID: "add-table", Rows: []string{"c0"}})
		_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "add-picked"})
		view := uiCall(t, p, protocol.UIParams{Kind: protocol.UINotify, Name: "addDone", Params: json.RawMessage(`{"kind":"add","result":{"added":[` + added + `]}}`)})
		mustTree(t, view, "after add")
		return h.lastReason()
	}
	const warning = "Server certificate NOT checked"
	long := strings.Repeat("n", 63)
	for _, tc := range []struct {
		added, want string
	}{
		{`{"name":"lab","host":"lab.example.com"}`, "Add cluster lab"},
		{`{"name":"a","host":"a.example.com"},{"name":"b","host":"b.example.com"}`, "Add 2 clusters"},
		{`{"name":"lab","host":"lab.example.com","certNotChecked":"true"}`, warning + ". Add cluster lab"},
		{`{"name":"` + long + `","host":"lab.example.com","certNotChecked":"true"}`, warning + ". Add cluster " + long},
		{`{"name":"a","host":"a.example.com"},{"name":"b","host":"b.example.com","certNotChecked":"true"},{"name":"c","host":"c.example.com","certNotChecked":"true"}`,
			warning + " for 2 of 3. Add 3 clusters. Not checked: b, c"},
	} {
		got := done(tc.added)
		if got != tc.want {
			t.Fatalf("reason %q, want %q", got, tc.want)
		}
		if !strings.Contains(got, warning) {
			continue
		}
		// What the app does with a plugin's words: clean them, drop them
		// whole if they read like its own prompt, cut them from the end.
		shown, err := promptwords.Clean(got, 0)
		if err != nil || shown != got || promptwords.PromptPhrase(shown) != "" {
			t.Fatalf("the app would not show %q as written: %q %v, prompt phrase %q", got, shown, err, promptwords.PromptPhrase(shown))
		}
		if cut, _ := promptwords.Clean(got, 60); !strings.HasPrefix(cut, warning) {
			t.Fatalf("cut to 60 characters the warning is lost: %q", cut)
		}
	}
	// Forty unchecked clusters: every name does not fit, the count does.
	var many []string
	for i := 0; i < 40; i++ {
		many = append(many, `{"name":"cluster-number-`+strings.Repeat("x", 20)+`","host":"h.example.com","certNotChecked":"true"}`)
	}
	if got := done(strings.Join(many, ",")); !strings.HasPrefix(got, warning+" for 40 of 40. Add 40 clusters. Not checked: cluster-number-") || !strings.HasSuffix(got, " more") || len(got) > 512 {
		t.Fatalf("long list: %d characters: %q", len(got), got)
	}

	// The table says it beside the cluster.
	h.mu.Lock()
	h.clusters = []map[string]any{
		{"name": "lab", "where": "Imported", "version": "", "insecure": true},
		{"name": "prod", "where": "Imported", "version": ""},
	}
	h.mu.Unlock()
	view := string(uiCall(t, p, protocol.UIParams{Kind: protocol.UIOpen}))
	if strings.Count(view, "Imported · server certificate not checked") != 1 {
		t.Fatalf("the table does not mark the one cluster: %s", view)
	}
}

// fakeAskKey is an address as the vault names it: lower case, with a port.
func fakeAskKey(host string) string {
	host = strings.ToLower(host)
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	return host
}

// importDoneWith opens a plugin, picks a kubeconfig to import and gives
// the tab kubed's result for it. It returns the view that follows.
func importDoneWith(t *testing.T, h *fakeHost, result string) string {
	t.Helper()
	p := loadPlugin(t, buildPluginWasm(t), h.handle)
	startPlugin(t, p)
	content := "YQ=="
	_ = uiCall(t, p, protocol.UIParams{Kind: protocol.UIFile, ID: "import-kubeconfig", Name: "config", ContentBase64: &content})
	h.resetCalls()
	view := uiCall(t, p, protocol.UIParams{Kind: protocol.UINotify, Name: "importDone", Params: json.RawMessage(`{"kind":"import","result":` + result + `}`)})
	mustTree(t, view, "after import")
	return string(view)
}

// An imported file whose contexts cannot all be used: the ones that pass
// are asked for and kept, and the tab names each one left out with its
// reason.
func TestPluginWasmImportNamesTheContextsLeftOut(t *testing.T) {
	requireWasip1(t)
	h := newFakeHost()
	view := importDoneWith(t, h, `{"added":[{"name":"do","host":"do.example.com"}],"failed":[
		"eks: its sign-in command is not one a plugin in this vault can do: add or update the plugin that signs in for this cluster",
		"old: cluster \"gone\" is not in the file"]}`)
	if got := h.askHosts(); len(got) != 1 || got[0] != "do.example.com" {
		t.Fatalf("asked for %v", got)
	}
	if h.called("removeClusters") {
		t.Fatalf("a cluster was taken out: %v", h.allParams("removeClusters"))
	}
	for _, want := range []string{
		"Not imported: eks: its sign-in command is not one a plugin in this vault can do: add or update the plugin that signs in for this cluster; old: cluster",
		`"tone":"error"`,
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("the tab lacks %q:\n%s", want, view)
		}
	}
}

// A cluster whose kubeconfig turns the certificate check off is kept
// only when the vault asked about its own address, in the approval that
// carries the warning. kubed is then told it was approved.
func TestPluginWasmUncheckedCertificateIsConfirmedAfterItsApproval(t *testing.T) {
	requireWasip1(t)
	h := newFakeHost()
	view := importDoneWith(t, h, `{"added":[
		{"name":"prod","host":"prod.example.com"},
		{"name":"lab","host":"Lab.example.com","certNotChecked":"true"}]}`)
	if got := h.lastReason(); got != "Server certificate NOT checked for 1 of 2. Add 2 clusters. Not checked: lab" {
		t.Fatalf("reason %q", got)
	}
	if got := h.allParams("confirmClusters"); len(got) != 1 || got[0] != `{"names":["lab"]}` {
		t.Fatalf("confirmClusters %v", got)
	}
	if h.called("removeClusters") || strings.Contains(view, "Not imported") {
		t.Fatalf("removed %v, view %s", h.allParams("removeClusters"), view)
	}
}

// The vault does not ask about an address it already allows, so nothing
// would say that the certificate of a new cluster there is not checked.
// When another cluster uses that address, or a rule that is not this
// plugin's allows it, the new cluster is taken out again and the tab says
// why. kubed is not told it was approved, and the address keeps its rule.
// The other clusters of the same import stay.
func TestPluginWasmUncheckedCertificateWithoutApprovalIsTakenOut(t *testing.T) {
	requireWasip1(t)
	h := newFakeHost()
	h.alreadyAllowed = map[string]bool{"lab.example.com:443": true, "also.example.com:6443": true}
	h.ownRules = map[string]bool{"lab.example.com:443": true}
	h.clusters = []map[string]any{
		{"name": "earlier", "where": "Imported", "version": "", "host": "lab.example.com"}, // uses lab's address
		{"name": "prod", "where": "Imported", "version": "", "host": "prod.example.com"},
		{"name": "lab", "where": "Imported", "version": "", "host": "lab.example.com", "insecure": true, "certUnconfirmed": true},
		{"name": "fresh", "where": "Imported", "version": "", "host": "fresh.example.com", "insecure": true, "certUnconfirmed": true},
		{"name": "also", "where": "Imported", "version": "", "host": "also.example.com:6443", "insecure": true, "certUnconfirmed": true},
	}
	view := importDoneWith(t, h, `{"added":[
		{"name":"prod","host":"prod.example.com"},
		{"name":"lab","host":"lab.example.com","certNotChecked":"true"},
		{"name":"fresh","host":"fresh.example.com","certNotChecked":"true"},
		{"name":"also","host":"also.example.com:6443","certNotChecked":"true"}],
		"failed":["eks: not supported"]}`)
	if got := h.allParams("removeClusters"); len(got) != 1 || got[0] != `{"names":["lab","also"]}` {
		t.Fatalf("removeClusters %v", got)
	}
	if got := h.allParams("confirmClusters"); len(got) != 1 || got[0] != `{"names":["fresh"]}` {
		t.Fatalf("confirmClusters %v", got)
	}
	// Only the address no other cluster uses was given back and asked
	// again; a rule that is not the plugin's stays, so nothing was shown.
	h.mu.Lock()
	dropped, allowed := strings.Join(h.dropped, ","), h.alreadyAllowed["lab.example.com:443"] && h.alreadyAllowed["also.example.com:6443"]
	h.mu.Unlock()
	if dropped != "also.example.com:6443" || !allowed {
		t.Fatalf("gave back %q, addresses still allowed: %t", dropped, allowed)
	}
	for _, want := range []string{
		"Not imported: eks: not supported; lab: its server certificate is not checked, and its address is already allowed, so nothing asked you about that.",
		"; also: its server certificate is not checked",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("the tab lacks %q:\n%s", want, view)
		}
	}

	// A cluster whose certificate is checked needs no approval of its own.
	h = newFakeHost()
	h.alreadyAllowed = map[string]bool{"prod.example.com:443": true}
	view = importDoneWith(t, h, `{"added":[{"name":"prod-2","host":"prod.example.com"}]}`)
	if h.called("confirmClusters") || h.called("removeClusters") || strings.Contains(view, "Not imported") {
		t.Fatalf("checked cluster at an allowed address: %v %s", h.methods(), view)
	}
}

// An address only a leftover rule of this plugin allows (the plugin was
// removed and added again, say) and no other cluster uses: the rule is
// given back and the address asked for again, so the approval with the
// warning is shown after all. Refusing it leaves the cluster out.
func TestPluginWasmUncheckedCertificateIsAskedAgainForALeftoverRule(t *testing.T) {
	requireWasip1(t)
	setup := func() *fakeHost {
		h := newFakeHost()
		h.alreadyAllowed = map[string]bool{"lab.example.com:443": true}
		h.ownRules = map[string]bool{"lab.example.com:443": true}
		h.clusters = []map[string]any{{"name": "lab", "where": "Imported", "version": "", "host": "lab.example.com", "insecure": true, "certUnconfirmed": true}}
		return h
	}
	const added = `{"added":[{"name":"lab","host":"lab.example.com","certNotChecked":"true"}]}`
	h := setup()
	view := importDoneWith(t, h, added)
	h.mu.Lock()
	prompts, reasons := h.prompts, strings.Join(h.reasons, " | ")
	h.mu.Unlock()
	if prompts != 1 || reasons != "Server certificate NOT checked. Add cluster lab" {
		t.Fatalf("asked %d times: %s", prompts, reasons)
	}
	if got := h.allParams("confirmClusters"); len(got) != 1 || got[0] != `{"names":["lab"]}` {
		t.Fatalf("confirmClusters %v", got)
	}
	if h.called("removeClusters") || strings.Contains(view, "Not imported") {
		t.Fatalf("removed %v, view %s", h.allParams("removeClusters"), view)
	}

	// Refused the second time.
	h = setup()
	h.declineHosts = map[string]bool{"lab.example.com": true}
	view = importDoneWith(t, h, added)
	h.mu.Lock()
	prompts = h.prompts
	h.mu.Unlock()
	if prompts != 1 || h.called("confirmClusters") || !strings.Contains(h.lastParams("removeClusters"), `"lab"`) || !strings.Contains(view, "Not imported: lab: its server certificate is not checked, and that was not approved") {
		t.Fatalf("asked %d times, confirm %v, remove %v, view %s", prompts, h.allParams("confirmClusters"), h.allParams("removeClusters"), view)
	}
}

// Asked in parts: an unchecked cluster in a part that was approved is
// confirmed, one in the refused part is taken out and never confirmed.
func TestPluginWasmUncheckedCertificateAskedInParts(t *testing.T) {
	requireWasip1(t)
	h := newFakeHost()
	h.declineAsk = true
	h.partialAdded = []string{"a.example.com:443"}
	_ = importDoneWith(t, h, `{"added":[
		{"name":"a","host":"a.example.com","certNotChecked":"true"},
		{"name":"b","host":"b.example.com","certNotChecked":"true"}]}`)
	if got := h.allParams("confirmClusters"); len(got) != 1 || got[0] != `{"names":["a"]}` {
		t.Fatalf("confirmClusters %v", got)
	}
	if got := h.allParams("removeClusters"); len(got) != 1 || got[0] != `{"names":["b"]}` {
		t.Fatalf("removeClusters %v", got)
	}
	// Refused whole: nothing is confirmed.
	h = newFakeHost()
	h.declineAsk = true
	_ = importDoneWith(t, h, `{"added":[{"name":"a","host":"a.example.com","certNotChecked":"true"}]}`)
	if h.called("confirmClusters") || !strings.Contains(h.lastParams("removeClusters"), `"a"`) {
		t.Fatalf("confirm %v, remove %v", h.allParams("confirmClusters"), h.allParams("removeClusters"))
	}
}

// A cluster left waiting for its approval (the app closed before it) is
// marked in the table.
func TestPluginWasmTableMarksAnUnapprovedUncheckedCertificate(t *testing.T) {
	requireWasip1(t)
	h := newFakeHost()
	h.clusters = []map[string]any{
		{"name": "lab", "where": "Imported", "version": "", "insecure": true, "certUnconfirmed": true},
		{"name": "ok", "where": "Imported", "version": "", "insecure": true},
	}
	p := loadPlugin(t, buildPluginWasm(t), h.handle)
	startPlugin(t, p)
	view := string(uiCall(t, p, protocol.UIParams{Kind: protocol.UIOpen}))
	if strings.Count(view, "Imported · server certificate not checked and not approved: remove it and add it again") != 1 || strings.Count(view, `"Imported · server certificate not checked"`) != 1 {
		t.Fatalf("the table: %s", view)
	}
}
