package protocol_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestMethodRoundTrip(t *testing.T) {
	t.Parallel()
	hi := base64.StdEncoding.EncodeToString([]byte("hi"))
	empty := ""
	tests := []struct {
		name  string
		build func(t *testing.T) any
		check func(t *testing.T, raw []byte)
	}{
		{
			name: "start",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(1), protocol.MethodStart, protocol.StartParams{
					Vault: "prod",
					Channels: map[string]protocol.Channel{
						"api": {
							Address: "https://127.0.0.1:41020",
							CA:      "~/.cv/channels/prod/hello/api/ca.pem",
							Cert:    "~/.cv/channels/prod/hello/api/client.pem",
							Key:     "~/.cv/channels/prod/hello/api/client.key",
						},
						"git": {Address: "127.0.0.1:41021"},
					},
					Variables: map[string][]string{"hosts": {"github.com", "*.visualstudio.com"}},
				})
			},
			check: func(t *testing.T, raw []byte) {
				req := mustDecodeRequest(t, raw)
				params, err := req.DecodeStart()
				if err != nil {
					t.Fatal(err)
				}
				if params.Vault != "prod" || params.Channels["api"].Address != "https://127.0.0.1:41020" {
					t.Fatalf("start = %+v", params)
				}
				if params.Channels["git"].CA != "" || params.Channels["api"].Key == "" {
					t.Fatalf("channels = %+v", params.Channels)
				}
				if got := params.Variables["hosts"]; len(got) != 2 || got[1] != "*.visualstudio.com" {
					t.Fatalf("variables = %+v", params.Variables)
				}
				if err := protocol.CheckAppRequest(req); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "stop",
			build: func(t *testing.T) any {
				return mustRequest(t, stringID(t, "stop-1"), protocol.MethodStop, protocol.StopParams{})
			},
			check: func(t *testing.T, raw []byte) {
				req := mustDecodeRequest(t, raw)
				if _, err := req.DecodeStop(); err != nil {
					t.Fatal(err)
				}
				omitted := []byte(`{"jsonrpc":"2.0","id":1,"method":"stop"}`)
				req, err := protocol.DecodeRequest(omitted)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := req.DecodeStop(); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "ui open",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(2), protocol.MethodUI, protocol.UIParams{Kind: protocol.UIOpen})
			},
			check: func(t *testing.T, raw []byte) {
				params := mustUI(t, raw)
				if params.Kind != protocol.UIOpen || params.ID != "" {
					t.Fatalf("ui = %+v", params)
				}
			},
		},
		{
			name: "ui click",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(2), protocol.MethodUI, protocol.UIParams{Kind: protocol.UIClick, ID: "check"})
			},
			check: func(t *testing.T, raw []byte) {
				params := mustUI(t, raw)
				if params.Kind != protocol.UIClick || params.ID != "check" {
					t.Fatalf("ui = %+v", params)
				}
			},
		},
		{
			name: "ui submit",
			build: func(t *testing.T) any {
				num, err := protocol.NewNumberValue("2")
				if err != nil {
					t.Fatal(err)
				}
				list, err := protocol.NewStringsValue([]string{"a", "b"})
				if err != nil {
					t.Fatal(err)
				}
				text, err := protocol.NewStringValue("lab")
				if err != nil {
					t.Fatal(err)
				}
				blank, err := protocol.NewStringValue("")
				if err != nil {
					t.Fatal(err)
				}
				return mustRequest(t, protocol.NumberID(2), protocol.MethodUI, protocol.UIParams{
					Kind: protocol.UISubmit,
					ID:   "demo-form",
					Values: map[string]protocol.UIValue{
						"name":  text,
						"count": num,
						"hosts": list,
						"note":  blank,
					},
				})
			},
			check: func(t *testing.T, raw []byte) {
				params := mustUI(t, raw)
				if s, ok := params.Values["name"].Text(); !ok || s != "lab" {
					t.Fatalf("name = %+v", params.Values["name"])
				}
				if s, ok := params.Values["count"].Number(); !ok || s != "2" {
					t.Fatalf("count = %q %v", s, ok)
				}
				if s, ok := params.Values["hosts"].Strings(); !ok || len(s) != 2 || s[0] != "a" {
					t.Fatalf("hosts = %+v", s)
				}
				if s, ok := params.Values["note"].Text(); !ok || s != "" {
					t.Fatalf("note = %q %v", s, ok)
				}
			},
		},
		{
			name: "ui notify",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(2), protocol.MethodUI, protocol.UIParams{
					Kind:   protocol.UINotify,
					Name:   "checkDone",
					Params: json.RawMessage(`{"text":"pong"}`),
				})
			},
			check: func(t *testing.T, raw []byte) {
				params := mustUI(t, raw)
				if params.Kind != protocol.UINotify || params.Name != "checkDone" {
					t.Fatalf("ui = %+v", params)
				}
				if string(params.Params) != `{"text":"pong"}` {
					t.Fatalf("notify params %s", params.Params)
				}
			},
		},
		{
			name: "ui file",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(2), protocol.MethodUI, protocol.UIParams{
					Kind:          protocol.UIFile,
					ID:            "import",
					Name:          "kubeconfig",
					ContentBase64: &hi,
				})
			},
			check: func(t *testing.T, raw []byte) {
				params := mustUI(t, raw)
				if params.Name != "kubeconfig" || params.ContentBase64 == nil || *params.ContentBase64 != hi {
					t.Fatalf("file = %+v", params)
				}
				body, err := protocol.DecodeContent(*params.ContentBase64)
				if err != nil || string(body) != "hi" {
					t.Fatalf("content = %q %v", body, err)
				}
			},
		},
		{
			name: "ui file empty",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(2), protocol.MethodUI, protocol.UIParams{
					Kind:          protocol.UIFile,
					ID:            "import",
					Name:          "empty.txt",
					ContentBase64: &empty,
				})
			},
			check: func(t *testing.T, raw []byte) {
				params := mustUI(t, raw)
				if params.ContentBase64 == nil || *params.ContentBase64 != "" {
					t.Fatalf("empty file = %+v", params)
				}
			},
		},
		{
			name: "ui select",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(2), protocol.MethodUI, protocol.UIParams{
					Kind: protocol.UISelect,
					ID:   "clusters",
					Rows: []string{"aks-prod", "aks-staging"},
				})
			},
			check: func(t *testing.T, raw []byte) {
				params := mustUI(t, raw)
				if len(params.Rows) != 2 || params.Rows[0] != "aks-prod" {
					t.Fatalf("rows = %+v", params.Rows)
				}
			},
		},
		{
			name: "ui select cleared",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(2), protocol.MethodUI, protocol.UIParams{
					Kind: protocol.UISelect,
					ID:   "clusters",
					Rows: []string{},
				})
			},
			check: func(t *testing.T, raw []byte) {
				params := mustUI(t, raw)
				if params.Rows == nil || len(params.Rows) != 0 {
					t.Fatalf("rows = %#v", params.Rows)
				}
			},
		},
		{
			name: "merge",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(4), protocol.MethodMerge, protocol.MergeParams{
					Files: map[string]string{"prod": hi, "dev": hi},
				})
			},
			check: func(t *testing.T, raw []byte) {
				req := mustDecodeRequest(t, raw)
				params, err := req.DecodeMerge()
				if err != nil {
					t.Fatal(err)
				}
				if params.Files["prod"] != hi || params.Files["dev"] != hi {
					t.Fatalf("files = %+v", params.Files)
				}
			},
		},
		{
			name: "daemon",
			build: func(t *testing.T) any {
				call := mustRequest(t, protocol.NumberID(3), "listContexts", map[string]any{"verbose": true})
				return mustRequest(t, protocol.NumberID(3), protocol.MethodDaemon, protocol.DaemonParams{
					Daemon: "kubed",
					Call:   call,
				})
			},
			check: func(t *testing.T, raw []byte) {
				req := mustDecodeRequest(t, raw)
				params, err := req.DecodeDaemon()
				if err != nil {
					t.Fatal(err)
				}
				if params.Daemon != "kubed" || params.Call.Method != "listContexts" {
					t.Fatalf("daemon = %+v", params)
				}
				if n, ok := params.Call.ID.Int(); !ok || n != 3 {
					t.Fatalf("call id = %s", params.Call.ID)
				}
				if err := protocol.CheckPluginRequest(req); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "export",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(5), protocol.MethodExport, protocol.ExportParams{
					Name:          "kube/prod.config",
					ContentBase64: hi,
				})
			},
			check: func(t *testing.T, raw []byte) {
				req := mustDecodeRequest(t, raw)
				params, err := req.DecodeExport()
				if err != nil {
					t.Fatal(err)
				}
				if params.Name != "kube/prod.config" || params.ContentBase64 != hi {
					t.Fatalf("export = %+v", params)
				}
			},
		},
		{
			name: "askHost",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(6), protocol.MethodAskHost, protocol.AskHostParams{
					Host:   "aks-prod.eastus.azmk8s.io",
					Reason: "Allow cluster aks-prod",
				})
			},
			check: func(t *testing.T, raw []byte) {
				req := mustDecodeRequest(t, raw)
				params, err := req.DecodeAskHost()
				if err != nil {
					t.Fatal(err)
				}
				if params.Host != "aks-prod.eastus.azmk8s.io" || params.Reason == "" {
					t.Fatalf("askHost = %+v", params)
				}
			},
		},
		{
			name: "addTool",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(8), protocol.MethodAddTool, protocol.AddToolParams{Tool: "kubelogin"})
			},
			check: func(t *testing.T, raw []byte) {
				req := mustDecodeRequest(t, raw)
				params, err := req.DecodeAddTool()
				if err != nil {
					t.Fatal(err)
				}
				if params.Tool != "kubelogin" {
					t.Fatalf("addTool = %+v", params)
				}
				if err := protocol.CheckPluginRequest(req); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "store set",
			build: func(t *testing.T) any {
				value := "dark"
				return mustRequest(t, protocol.NumberID(7), protocol.MethodStore, protocol.StoreParams{
					Op: protocol.StoreSet, Key: "theme", Value: &value,
				})
			},
			check: func(t *testing.T, raw []byte) {
				params := mustStore(t, raw)
				if params.Op != protocol.StoreSet || params.Value == nil || *params.Value != "dark" {
					t.Fatalf("store = %+v", params)
				}
			},
		},
		{
			name: "store get",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(7), protocol.MethodStore, protocol.StoreParams{
					Op: protocol.StoreGet, Key: "theme",
				})
			},
			check: func(t *testing.T, raw []byte) {
				params := mustStore(t, raw)
				if params.Op != protocol.StoreGet || params.Value != nil {
					t.Fatalf("store = %+v", params)
				}
			},
		},
		{
			name: "store delete",
			build: func(t *testing.T) any {
				return mustRequest(t, protocol.NumberID(7), protocol.MethodStore, protocol.StoreParams{
					Op: protocol.StoreDelete, Key: "theme",
				})
			},
			check: func(t *testing.T, raw []byte) {
				params := mustStore(t, raw)
				if params.Op != protocol.StoreDelete || params.Value != nil {
					t.Fatalf("store = %+v", params)
				}
			},
		},
		{
			name: "audit",
			build: func(t *testing.T) any {
				return mustNote(t, protocol.MethodAudit, protocol.AuditParams{
					Event:  "added cluster aks-prod",
					Fields: map[string]string{"cluster": "aks-prod"},
				})
			},
			check: func(t *testing.T, raw []byte) {
				note := mustDecodeNote(t, raw)
				params, err := note.DecodeAudit()
				if err != nil {
					t.Fatal(err)
				}
				if params.Event != "added cluster aks-prod" || params.Fields["cluster"] != "aks-prod" {
					t.Fatalf("audit = %+v", params)
				}
				if err := protocol.CheckPluginNotification(note); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "log",
			build: func(t *testing.T) any {
				return mustNote(t, protocol.MethodLog, protocol.LogParams{
					Level:   protocol.LevelWarn,
					Message: "refreshing kubeconfig\nline two",
				})
			},
			check: func(t *testing.T, raw []byte) {
				note := mustDecodeNote(t, raw)
				params, err := note.DecodeLog()
				if err != nil {
					t.Fatal(err)
				}
				if params.Level != protocol.LevelWarn || !strings.Contains(params.Message, "\n") {
					t.Fatalf("log = %+v", params)
				}
			},
		},
	}
	seen := map[string]bool{}
	for _, test := range tests {
		seen[methodOf(test.name)] = true
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			msg := test.build(t)
			raw := cycleJSON(t, msg)
			test.check(t, raw)
		})
	}
	for _, method := range []string{
		protocol.MethodStart, protocol.MethodStop, protocol.MethodUI, protocol.MethodMerge,
		protocol.MethodDaemon, protocol.MethodExport, protocol.MethodAskHost, protocol.MethodAddTool, protocol.MethodStore,
		protocol.MethodAudit, protocol.MethodLog,
	} {
		if !seen[method] {
			t.Errorf("no round trip for %s", method)
		}
	}
}

func TestResultRoundTrip(t *testing.T) {
	t.Parallel()
	hi := base64.StdEncoding.EncodeToString([]byte("hi"))
	tree := json.RawMessage(`{"stack":[{"text":{"value":"a<b"}}]}`)
	value := "dark"
	tests := []struct {
		name   string
		result any
		check  func(t *testing.T, resp protocol.Response)
	}{
		{
			name:   "start",
			result: protocol.StartResult{},
			check: func(t *testing.T, resp protocol.Response) {
				if err := resp.DecodeResult(&protocol.StartResult{}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:   "stop",
			result: protocol.StopResult{},
			check: func(t *testing.T, resp protocol.Response) {
				var got protocol.StopResult
				if err := resp.DecodeResult(&got); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:   "ui",
			result: protocol.UIResult{Tree: tree},
			check: func(t *testing.T, resp protocol.Response) {
				var got protocol.UIResult
				if err := resp.DecodeResult(&got); err != nil {
					t.Fatal(err)
				}
				var tree struct {
					Stack []struct {
						Text struct {
							Value string `json:"value"`
						} `json:"text"`
					} `json:"stack"`
				}
				if err := json.Unmarshal(got.Tree, &tree); err != nil {
					t.Fatalf("tree: %v\n%s", err, got.Tree)
				}
				if len(tree.Stack) != 1 || tree.Stack[0].Text.Value != "a<b" {
					t.Fatalf("tree = %s", got.Tree)
				}
			},
		},
		{
			name:   "merge",
			result: protocol.MergeResult{ContentBase64: hi},
			check: func(t *testing.T, resp protocol.Response) {
				var got protocol.MergeResult
				if err := resp.DecodeResult(&got); err != nil {
					t.Fatal(err)
				}
				if got.ContentBase64 != hi {
					t.Fatalf("merge = %+v", got)
				}
			},
		},
		{
			name:   "daemon",
			result: protocol.DaemonResult{Value: json.RawMessage(`{"contexts":["aks-prod","aks-staging"]}`)},
			check: func(t *testing.T, resp protocol.Response) {
				var got protocol.DaemonResult
				if err := resp.DecodeResult(&got); err != nil {
					t.Fatal(err)
				}
				if !bytes.Contains(got.Value, []byte("aks-prod")) {
					t.Fatalf("daemon result = %s", got.Value)
				}
			},
		},
		{
			name:   "export",
			result: protocol.ExportResult{},
			check: func(t *testing.T, resp protocol.Response) {
				if err := resp.DecodeResult(&protocol.ExportResult{}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:   "askHost",
			result: protocol.AskHostResult{},
			check: func(t *testing.T, resp protocol.Response) {
				if err := resp.DecodeResult(&protocol.AskHostResult{}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:   "store get",
			result: protocol.StoreResult{Value: &value},
			check: func(t *testing.T, resp protocol.Response) {
				var got protocol.StoreResult
				if err := resp.DecodeResult(&got); err != nil {
					t.Fatal(err)
				}
				if got.Value == nil || *got.Value != "dark" {
					t.Fatalf("store = %+v", got)
				}
			},
		},
		{
			name:   "store set",
			result: protocol.StoreResult{},
			check: func(t *testing.T, resp protocol.Response) {
				var got protocol.StoreResult
				if err := resp.DecodeResult(&got); err != nil {
					t.Fatal(err)
				}
				if got.Value != nil {
					t.Fatalf("store set result = %+v", got)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			resp, err := protocol.NewResult(protocol.NumberID(1), test.result)
			if err != nil {
				t.Fatal(err)
			}
			raw := cycleJSON(t, resp)
			decoded, err := protocol.DecodeResponse(raw)
			if err != nil {
				t.Fatalf("decode: %v\n%s", err, raw)
			}
			if decoded.Success() != nil {
				t.Fatal(decoded.Success())
			}
			test.check(t, decoded)
		})
	}
}

func TestBadParams(t *testing.T) {
	t.Parallel()
	hi := base64.StdEncoding.EncodeToString([]byte("hi"))
	tests := []struct {
		name string
		body string
	}{
		{name: "start missing vault", body: `{"channels":{},"variables":{}}`},
		{name: "start bad vault", body: `{"vault":"Prod","channels":{},"variables":{}}`},
		{name: "start unknown field", body: `{"vault":"prod","channels":{},"variables":{},"extra":1}`},
		{name: "start channels null", body: `{"vault":"prod","channels":null}`},
		{name: "start partial cert", body: `{"vault":"prod","channels":{"api":{"address":"https://127.0.0.1:1","ca":"ca.pem"}}}`},
		{name: "start bad channel name", body: `{"vault":"prod","channels":{"API":{"address":"https://127.0.0.1:1"}}}`},
		{name: "start null variable", body: `{"vault":"prod","variables":{"hosts":null}}`},
		{name: "start empty variable value", body: `{"vault":"prod","variables":{"hosts":[""]}}`},
		{name: "stop extra", body: `{"reason":"lock"}`},
		{name: "ui bad kind", body: `{"kind":"nope"}`},
		{name: "ui click missing id", body: `{"kind":"click"}`},
		{name: "ui click with values", body: `{"kind":"click","id":"check","values":{}}`},
		{name: "ui open with rows", body: `{"kind":"open","rows":[]}`},
		{name: "ui submit missing values", body: `{"kind":"submit","id":"form"}`},
		{name: "ui submit bool", body: `{"kind":"submit","id":"form","values":{"ok":true}}`},
		{name: "ui submit object", body: `{"kind":"submit","id":"form","values":{"ok":{"a":1}}}`},
		{name: "ui file bad name", body: `{"kind":"file","id":"import","name":"../kube","contentBase64":"` + hi + `"}`},
		{name: "ui file bad base64", body: `{"kind":"file","id":"import","name":"kube","contentBase64":"****"}`},
		{name: "ui file missing padding", body: `{"kind":"file","id":"import","name":"kube","contentBase64":"aGk"}`},
		{name: "ui select duplicate", body: `{"kind":"select","id":"clusters","rows":["a","a"]}`},
		{name: "ui select missing rows", body: `{"kind":"select","id":"clusters"}`},
		{name: "ui unknown field", body: `{"kind":"open","title":"Hello"}`},
		{name: "ui notify missing name", body: `{"kind":"notify","values":{}}`},
		{name: "ui notify with id", body: `{"kind":"notify","id":"check","name":"progress"}`},
		{name: "ui notify values array", body: `{"kind":"notify","name":"progress","values":[]}`},
		{name: "ui click with notify name", body: `{"kind":"click","id":"check","name":"progress"}`},
		{name: "merge missing files", body: `{}`},
		{name: "merge bad base64", body: `{"files":{"prod":"not base64"}}`},
		{name: "merge files null", body: `{"files":null}`},
		{name: "daemon sketch call", body: `{"daemon":"kubed","call":{"method":"listContexts"}}`},
		{name: "daemon bad name", body: `{"daemon":"KubeD","call":{"jsonrpc":"2.0","id":1,"method":"status"}}`},
		{name: "daemon missing call", body: `{"daemon":"kubed"}`},
		{name: "export dotdot", body: `{"name":"kube/../secret","contentBase64":"` + hi + `"}`},
		{name: "export absolute", body: `{"name":"/etc/passwd","contentBase64":"` + hi + `"}`},
		{name: "export tilde", body: `{"name":"~/x","contentBase64":"` + hi + `"}`},
		{name: "export empty name", body: `{"name":"","contentBase64":""}`},
		{name: "askHost url", body: `{"host":"https://example.com","reason":"need it"}`},
		{name: "askHost wildcard", body: `{"host":"*.example.com","reason":"need it"}`},
		{name: "askHost empty reason", body: `{"host":"example.com","reason":""}`},
		{name: "askHost unknown", body: `{"host":"example.com","reason":"need it","port":443}`},
		{name: "store bad op", body: `{"op":"list","key":"theme"}`},
		{name: "store get with value", body: `{"op":"get","key":"theme","value":"x"}`},
		{name: "store set missing value", body: `{"op":"set","key":"theme"}`},
		{name: "store bad key", body: `{"op":"get","key":"has space"}`},
		{name: "audit empty event", body: `{"event":"","fields":{}}`},
		{name: "audit bad field", body: `{"event":"added cluster","fields":{"bad key":"x"}}`},
		{name: "log bad level", body: `{"level":"warning","message":"hi"}`},
		{name: "log empty message", body: `{"level":"info","message":""}`},
		{name: "log control", body: "{\"level\":\"info\",\"message\":\"bad\\u0000byte\"}"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var probe map[string]json.RawMessage
			if err := json.Unmarshal([]byte(test.body), &probe); err != nil {
				t.Fatalf("fixture is not JSON: %v", err)
			}
			if err := decodeBad(test.name, []byte(test.body)); err == nil {
				t.Fatal("accepted bad params")
			}
		})
	}
	if _, err := protocol.NewStringValue("has\nnewline"); err == nil {
		t.Fatal("string value accepted a newline")
	}
	if _, err := protocol.NewNumberValue("01"); err == nil {
		t.Fatal("number value accepted a leading zero")
	}
	if _, err := protocol.NewNumberValue("true"); err == nil {
		t.Fatal("number value accepted a bool")
	}
	huge := strings.Repeat("a", protocol.MaxContentBytes+1)
	encoded := base64.StdEncoding.EncodeToString([]byte(huge))
	if _, err := protocol.DecodeContent(encoded); err == nil {
		t.Fatal("content over MaxContentBytes was accepted")
	}
	bigValue := strings.Repeat("a", protocol.MaxStoreValueBytes+1)
	if err := (protocol.StoreParams{Op: protocol.StoreSet, Key: "theme", Value: &bigValue}).Validate(); err == nil {
		t.Fatal("store value over the limit was accepted")
	}
}

func TestDirectionGuards(t *testing.T) {
	t.Parallel()
	start := mustRequest(t, protocol.NumberID(1), protocol.MethodStart, protocol.StartParams{Vault: "prod"})
	if err := protocol.CheckPluginRequest(start); err == nil {
		t.Fatal("plugin check accepted start")
	}
	if err := protocol.CheckAppRequest(start); err != nil {
		t.Fatal(err)
	}
	logNote := mustNote(t, protocol.MethodLog, protocol.LogParams{Level: protocol.LevelInfo, Message: "hi"})
	if err := protocol.CheckPluginNotification(logNote); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(logNote)
	if err != nil {
		t.Fatal(err)
	}
	// A log line that carries an id is a request, not a notification.
	asRequest := bytes.Replace(raw, []byte(`{`), []byte(`{"id":1,`), 1)
	req, err := protocol.DecodeRequest(asRequest)
	if err != nil {
		t.Fatalf("log with an id: %v\n%s", err, asRequest)
	}
	if err := protocol.CheckPluginRequest(req); err == nil {
		t.Fatal("plugin request check accepted log")
	}
	if _, err := protocol.DecodeNotification(asRequest); err == nil {
		t.Fatal("log with an id decoded as a notification")
	}
	progress := []byte(`{"jsonrpc":"2.0","method":"progress","params":{"text":"Reading kubeconfig"}}`)
	note, err := protocol.DecodeNotification(progress)
	if err != nil {
		t.Fatal(err)
	}
	if err := protocol.CheckPluginNotification(note); err == nil {
		t.Fatal("progress is not a cv.plugin.v1 notification")
	}
}

func TestExamplesDecode(t *testing.T) {
	t.Parallel()
	hi := base64.StdEncoding.EncodeToString([]byte("hello"))
	examples := []string{
		`{"jsonrpc":"2.0","id":1,"method":"start","params":{"vault":"prod","channels":{"api":{"address":"https://127.0.0.1:41020","ca":"~/.cv/channels/prod/hello/api/ca.pem","cert":"~/.cv/channels/prod/hello/api/client.pem","key":"~/.cv/channels/prod/hello/api/client.key"}},"variables":{"hosts":["github.com"]}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"stop","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"ui","params":{"kind":"click","id":"check"}}`,
		`{"jsonrpc":"2.0","id":2,"result":{"stack":[{"text":{"value":"Hello"}}]}}`,
		`{"jsonrpc":"2.0","id":4,"method":"merge","params":{"files":{"prod":"` + hi + `","dev":"` + hi + `"}}}`,
		`{"jsonrpc":"2.0","id":4,"result":{"contentBase64":"` + hi + `"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"daemon","params":{"daemon":"kubed","call":{"jsonrpc":"2.0","id":3,"method":"listContexts"}}}`,
		`{"jsonrpc":"2.0","id":3,"result":{"contexts":["aks-prod","aks-staging"]}}`,
		`{"jsonrpc":"2.0","id":5,"method":"export","params":{"name":"kube/prod.config","contentBase64":"` + hi + `"}}`,
		`{"jsonrpc":"2.0","id":6,"method":"askHost","params":{"host":"aks-prod.eastus.azmk8s.io","reason":"Allow cluster aks-prod"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"store","params":{"op":"set","key":"theme","value":"dark"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"store","params":{"op":"get","key":"theme"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"store","params":{"op":"delete","key":"theme"}}`,
		`{"jsonrpc":"2.0","method":"audit","params":{"event":"added cluster aks-prod","fields":{"cluster":"aks-prod"}}}`,
		`{"jsonrpc":"2.0","method":"log","params":{"level":"info","message":"refreshing kubeconfig"}}`,
	}
	for i, example := range examples {
		msg, err := protocol.Decode([]byte(example))
		if err != nil {
			t.Fatalf("example %d: %v\n%s", i, err, example)
		}
		switch msg.Kind() {
		case protocol.KindRequest:
			req, err := msg.Request()
			if err != nil {
				t.Fatal(err)
			}
			if err := checkExampleRequest(req); err != nil {
				t.Fatalf("example %d: %v", i, err)
			}
		case protocol.KindNotification:
			note, err := msg.Notification()
			if err != nil {
				t.Fatal(err)
			}
			if err := protocol.CheckPluginNotification(note); err != nil {
				t.Fatalf("example %d: %v", i, err)
			}
		case protocol.KindResponse:
			resp, err := msg.Response()
			if err != nil {
				t.Fatal(err)
			}
			if err := resp.Success(); err != nil {
				t.Fatalf("example %d: %v", i, err)
			}
		default:
			t.Fatalf("example %d: kind %s", i, msg.Kind())
		}
	}
}

func checkExampleRequest(req protocol.Request) error {
	if protocol.IsAppMethod(req.Method) {
		return protocol.CheckAppRequest(req)
	}
	return protocol.CheckPluginRequest(req)
}

func methodOf(name string) string {
	switch {
	case strings.HasPrefix(name, "ui"):
		return protocol.MethodUI
	case strings.HasPrefix(name, "store"):
		return protocol.MethodStore
	default:
		return name
	}
}

func mustRequest(t *testing.T, id protocol.ID, method string, params any) protocol.Request {
	t.Helper()
	req, err := protocol.NewRequest(id, method, params)
	if err != nil {
		t.Fatalf("NewRequest %s: %v", method, err)
	}
	return req
}

func stringID(t *testing.T, s string) protocol.ID {
	t.Helper()
	id, err := protocol.StringID(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustNote(t *testing.T, method string, params any) protocol.Notification {
	t.Helper()
	note, err := protocol.NewNotification(method, params)
	if err != nil {
		t.Fatalf("NewNotification %s: %v", method, err)
	}
	return note
}

func cycleJSON(t *testing.T, v any) []byte {
	t.Helper()
	first, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var mid any
	switch v.(type) {
	case protocol.Request:
		var decoded protocol.Request
		if err := json.Unmarshal(first, &decoded); err != nil {
			t.Fatalf("unmarshal: %v\n%s", err, first)
		}
		mid = decoded
	case protocol.Notification:
		var decoded protocol.Notification
		if err := json.Unmarshal(first, &decoded); err != nil {
			t.Fatalf("unmarshal: %v\n%s", err, first)
		}
		mid = decoded
	case protocol.Response:
		var decoded protocol.Response
		if err := json.Unmarshal(first, &decoded); err != nil {
			t.Fatalf("unmarshal: %v\n%s", err, first)
		}
		mid = decoded
	default:
		t.Fatalf("unsupported %T", v)
	}
	second, err := json.Marshal(mid)
	if err != nil {
		t.Fatalf("remarshal: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("json changed\n%s\n%s", first, second)
	}
	return first
}

func mustDecodeRequest(t *testing.T, raw []byte) protocol.Request {
	t.Helper()
	req, err := protocol.DecodeRequest(raw)
	if err != nil {
		t.Fatalf("decode request: %v\n%s", err, raw)
	}
	return req
}

func mustDecodeNote(t *testing.T, raw []byte) protocol.Notification {
	t.Helper()
	note, err := protocol.DecodeNotification(raw)
	if err != nil {
		t.Fatalf("decode notification: %v\n%s", err, raw)
	}
	return note
}

func mustUI(t *testing.T, raw []byte) protocol.UIParams {
	t.Helper()
	req := mustDecodeRequest(t, raw)
	params, err := req.DecodeUI()
	if err != nil {
		t.Fatal(err)
	}
	return params
}

func mustStore(t *testing.T, raw []byte) protocol.StoreParams {
	t.Helper()
	req := mustDecodeRequest(t, raw)
	params, err := req.DecodeStore()
	if err != nil {
		t.Fatal(err)
	}
	return params
}

func decodeBad(name string, body []byte) error {
	switch {
	case strings.HasPrefix(name, "start"):
		_, err := protocol.DecodeStartParams(body)
		return err
	case strings.HasPrefix(name, "stop"):
		_, err := protocol.DecodeStopParams(body)
		return err
	case strings.HasPrefix(name, "ui"):
		_, err := protocol.DecodeUIParams(body)
		return err
	case strings.HasPrefix(name, "merge"):
		_, err := protocol.DecodeMergeParams(body)
		return err
	case strings.HasPrefix(name, "daemon"):
		_, err := protocol.DecodeDaemonParams(body)
		return err
	case strings.HasPrefix(name, "export"):
		_, err := protocol.DecodeExportParams(body)
		return err
	case strings.HasPrefix(name, "askHost"):
		_, err := protocol.DecodeAskHostParams(body)
		return err
	case strings.HasPrefix(name, "store"):
		_, err := protocol.DecodeStoreParams(body)
		return err
	case strings.HasPrefix(name, "audit"):
		_, err := protocol.DecodeAuditParams(body)
		return err
	case strings.HasPrefix(name, "log"):
		_, err := protocol.DecodeLogParams(body)
		return err
	default:
		return errors.New("no decoder for " + name)
	}
}
