package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/wire"
)

// Lines the app sends that must never reach a daemon: integration calls
// (which hand out tokens and kubeconfigs) in any spelling a daemon's
// encoding/json would still read as "method", and lines a daemon could
// read differently from the check.
var appRefused = []struct {
	name, line string
	want       error
}{
	{"plain", `{"jsonrpc":"2.0","id":1,"method":"cv/git/v1/git-credential","params":{"host":"github.com"}}`, errIntegrationFromApp},
	{"kubeconfig", `{"jsonrpc":"2.0","id":1,"method":"cv/kubernetes/v1/kubeconfig"}`, errIntegrationFromApp},
	{"git-hosts", `{"jsonrpc":"2.0","id":1,"method":"cv/git/v1/git-hosts","params":{}}`, errIntegrationFromApp},
	{"escaped-slash", `{"jsonrpc":"2.0","id":1,"method":"cv\/git\/v1\/git-credential"}`, errIntegrationFromApp},
	{"unicode-slash", `{"jsonrpc":"2.0","id":1,"method":"cv/git/v1/git-credential"}`, errIntegrationFromApp},
	{"leading-space", `{"jsonrpc":"2.0","id":1,"method":" cv/git/v1/git-credential"}`, errIntegrationFromApp},
	{"unicode-key", `{"jsonrpc":"2.0","id":1,"method":"cv/git/v1/git-credential"}`, errIntegrationFromApp},
	{"escaped-all-key", `{"jsonrpc":"2.0","id":1,"method":"cv/git/v1/git-credential"}`, errIntegrationFromApp},

	{"key-Method", `{"jsonrpc":"2.0","id":1,"Method":"cv/git/v1/git-credential","params":{"host":"github.com"}}`, errRequestFromApp},
	{"key-METHOD", `{"jsonrpc":"2.0","id":1,"METHOD":"cv/git/v1/git-credential"}`, errRequestFromApp},
	{"key-MeThOd", `{"jsonrpc":"2.0","id":1,"MeThOd":"cv/git/v1/git-credential"}`, errRequestFromApp},
	{"key-escaped-upper", `{"jsonrpc":"2.0","id":1,"Method":"cv/git/v1/git-credential"}`, errRequestFromApp},
	{"key-escaped-upper-status", `{"jsonrpc":"2.0","id":1,"Method":"status"}`, errRequestFromApp},
	{"key-Method-status", `{"jsonrpc":"2.0","id":1,"Method":"status"}`, errRequestFromApp},
	{"two-keys", `{"jsonrpc":"2.0","id":1,"method":"status","METHOD":"cv/git/v1/git-credential"}`, errRequestFromApp},
	{"two-keys-method-last", `{"jsonrpc":"2.0","id":1,"METHOD":"cv/git/v1/git-credential","method":"status"}`, errRequestFromApp},
	{"two-keys-escaped", `{"jsonrpc":"2.0","id":1,"method":"status","METHOD":"cv/git/v1/git-credential"}`, errRequestFromApp},
	{"dup-status-then-int", `{"jsonrpc":"2.0","id":1,"method":"status","method":"cv/git/v1/git-credential"}`, errRequestFromApp},
	{"dup-int-then-status", `{"jsonrpc":"2.0","id":1,"method":"cv/git/v1/git-credential","method":"status"}`, errRequestFromApp},
	{"dup-escaped", `{"jsonrpc":"2.0","id":1,"method":"status","method":"cv/git/v1/git-credential"}`, errRequestFromApp},
	{"dup-status", `{"jsonrpc":"2.0","id":1,"method":"status","method":"status"}`, errRequestFromApp},
	{"dup-id", `{"jsonrpc":"2.0","id":1,"id":2,"method":"status"}`, errRequestFromApp},
	{"dup-ID", `{"jsonrpc":"2.0","id":1,"ID":2,"method":"status"}`, errRequestFromApp},
	{"dup-params", `{"jsonrpc":"2.0","id":1,"method":"login","params":{},"PARAMS":{"host":"x"}}`, errRequestFromApp},
	{"dup-jsonrpc", `{"jsonrpc":"2.0","JsonRpc":"1.0","id":1,"method":"status"}`, errRequestFromApp},
	// encoding/json folds Unicode too: U+017F (long s) matches "s".
	{"long-s-params", `{"jsonrpc":"2.0","id":1,"method":"login","paramſ":{"host":"x"}}`, errRequestFromApp},
	{"unknown-field", `{"jsonrpc":"2.0","id":1,"method":"status","extra":true}`, errRequestFromApp},
	{"response", `{"jsonrpc":"2.0","id":1,"result":{}}`, errRequestFromApp},
	{"no-method", `{"jsonrpc":"2.0","id":1}`, errRequestFromApp},
	{"method-object", `{"jsonrpc":"2.0","id":1,"method":{"a":1}}`, errRequestFromApp},
	{"method-null", `{"jsonrpc":"2.0","id":1,"method":null}`, errRequestFromApp},
	{"method-number", `{"jsonrpc":"2.0","id":1,"method":7}`, errRequestFromApp},
	{"array", `[{"jsonrpc":"2.0","id":1,"method":"cv/git/v1/git-credential"}]`, errRequestFromApp},
	{"string", `"cv/git/v1/git-credential"`, errRequestFromApp},
	{"trailing-object", `{"jsonrpc":"2.0","id":1,"method":"status"}{"jsonrpc":"2.0","id":2,"method":"cv/git/v1/git-credential"}`, errRequestFromApp},
	{"trailing-garbage", `{"jsonrpc":"2.0","id":1,"method":"status"} x`, errRequestFromApp},
	{"not-json", `{"jsonrpc":"2.0","id":1,"method":"status"`, errRequestFromApp},
}

// Calls from the Mac (plugin.wasm through the app) must never reach a
// daemon's integration methods, however the line spells the method.
func TestAppRequestRefused(t *testing.T) {
	for _, tc := range appRefused {
		t.Run(tc.name, func(t *testing.T) {
			got, err := appRequest(json.RawMessage(tc.line))
			if err == nil {
				t.Fatalf("allowed, forwards %s", got)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
		})
	}
}

// Normal calls still pass, re-encoded from the checked members so a daemon
// reads exactly what was judged.
func TestAppRequestForwardsCanonical(t *testing.T) {
	cases := []struct{ name, line, want string }{
		{"status", `{"jsonrpc":"2.0","id":1,"method":"status"}`,
			`{"jsonrpc":"2.0","id":1,"method":"status"}`},
		{"engine-shape", `{"jsonrpc":"2.0","id":42,"method":"login","params":{"host":"github.com","method":"a/b"}}`,
			`{"jsonrpc":"2.0","id":42,"method":"login","params":{"host":"github.com","method":"a/b"}}`},
		{"string-id", `{"jsonrpc":"2.0","id":"x-1","method":"status"}`,
			`{"jsonrpc":"2.0","id":"x-1","method":"status"}`},
		{"notification", `{"jsonrpc":"2.0","method":"ui","params":[1,2]}`,
			`{"jsonrpc":"2.0","method":"ui","params":[1,2]}`},
		{"reordered", `{"params":{"a":1},"method":"status","id":7,"jsonrpc":"2.0"}`,
			`{"jsonrpc":"2.0","id":7,"method":"status","params":{"a":1}}`},
		{"spaces", ` { "jsonrpc" : "2.0" , "id" : 1 , "method" : "status" } `,
			`{"jsonrpc":"2.0","id":1,"method":"status"}`},
		{"escaped-key", `{"jsonrpc":"2.0","id":1,"method":"status"}`,
			`{"jsonrpc":"2.0","id":1,"method":"status"}`},
		{"escaped-value", `{"jsonrpc":"2.0","id":1,"method":"status"}`,
			`{"jsonrpc":"2.0","id":1,"method":"status"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := appRequest(json.RawMessage(tc.line))
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("forwards %s, want %s", got, tc.want)
			}
		})
	}
}

// Every variant goes through the real agent to a daemon that decodes with
// encoding/json, as the plugin daemons do, and echoes the method it read.
// No refused line may reach it.
func TestControlMethodSpellings(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	st := boot(t, dir, []supervisor.Daemon{{
		Plugin: "hello",
		Name:   "hellod",
		Path:   os.Args[0],
		Args:   []string{"--cv-daemon", "--id=hellod", "--ready=" + ready},
	}}, &memDisk{})
	waitReady(t, ready)
	waitRunning(t, st.sup, "hello", "hellod")

	c := dial(t, st.ln)
	if err := wire.WriteOpen(c, wire.Open{Plugin: "hello"}); err != nil {
		t.Fatal(err)
	}
	if err := wire.ReadReply(c); err != nil {
		t.Fatal(err)
	}
	if err := c.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	enc := wire.NewEncoder(c)
	dec := wire.NewDecoder(c)

	type reply struct {
		Result *struct {
			Method string `json:"method"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	// send writes one line, then a plain status call as a marker, and
	// returns the reply to the first line if one came before the marker's.
	// ok is false when the wire itself refused the line.
	marker := 1000
	send := func(line string) (r *reply, ok bool) {
		t.Helper()
		if err := enc.Encode(wire.Control{Daemon: "hellod", Msg: json.RawMessage(line)}); err != nil {
			return nil, false
		}
		marker++
		probe := `{"jsonrpc":"2.0","id":` + itoa(marker) + `,"method":"status"}`
		if err := enc.Encode(wire.Control{Daemon: "hellod", Msg: json.RawMessage(probe)}); err != nil {
			t.Fatal(err)
		}
		for {
			got, err := dec.Decode()
			if err != nil {
				t.Fatal(err)
			}
			var head struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(got.Msg, &head)
			if string(head.ID) == itoa(marker) {
				return r, true
			}
			if r != nil {
				t.Fatalf("two replies to one line: %s", got.Msg)
			}
			r = &reply{}
			if err := json.Unmarshal(got.Msg, r); err != nil {
				t.Fatal(err)
			}
		}
	}

	for _, tc := range appRefused {
		r, ok := send(tc.line)
		if !ok {
			continue
		}
		if r == nil {
			t.Errorf("%s: no reply", tc.name)
			continue
		}
		if r.Result != nil {
			t.Errorf("%s: reached the daemon, which read method %q", tc.name, r.Result.Method)
			continue
		}
		if r.Error == nil || r.Error.Message != tc.want.Error() {
			t.Errorf("%s: reply %+v, want error %q", tc.name, r, tc.want)
		}
	}

	for _, line := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"status","params":{"method":"a/b"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"status"}`,
		`{"params":{},"method":"status","id":3,"jsonrpc":"2.0"}`,
	} {
		r, ok := send(line)
		if !ok || r == nil || r.Result == nil || r.Result.Method != "status" {
			t.Fatalf("%s: reply %+v", line, r)
		}
	}
}
