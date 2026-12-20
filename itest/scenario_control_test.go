//go:build fakes

package itest

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/spec/protocol"
	"github.com/dlebee/credential-vault/spec/wire"
)

// TestScenarioControlStreamNoIntegrationCalls opens the control stream the
// engine opens to a vault, for a signed-in GitHub CLI, and asks its daemon
// for the GitHub token in every spelling of "method" that encoding/json
// would still read. Integration calls carry tokens between daemons in the
// vault; none may be answered for a line from the Mac. The token is never
// logged.
func TestScenarioControlStreamNoIntegrationCalls(t *testing.T) {
	h := NewHarness(t)
	var (
		mu      sync.Mutex
		machine vm.Machine
	)
	if err := h.Hyper.SetOnStart(func(m vm.Machine) {
		mu.Lock()
		machine = m
		mu.Unlock()
	}); err != nil {
		t.Fatal(err)
	}
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "github-cli", h.Dist("github-cli"), nil)
	_ = h.Click("prod", "github-cli", "github-sign-in")
	if err := h.Inet.ApproveGitHub(); err != nil {
		t.Fatal(err)
	}
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginEvent(context.Background(), "prod", "github-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "github-refresh"})
		return err == nil && strings.Contains(string(v), "Signed in to GitHub")
	})

	mu.Lock()
	m := machine
	mu.Unlock()
	if m == nil {
		t.Fatal("vault machine not captured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	conn, err := m.Dial(ctx, agent.DefaultVsockPort)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := wire.WriteOpen(conn, wire.Open{Plugin: "github-cli"}); err != nil {
		t.Fatal(err)
	}
	if err := wire.ReadReply(conn); err != nil {
		t.Fatal(err)
	}
	enc := wire.NewEncoder(conn)
	dec := wire.NewDecoder(conn)
	call := func(id int, line string) []byte {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		defer conn.SetDeadline(time.Time{})
		if err := enc.Encode(wire.Control{Daemon: "cli", Msg: json.RawMessage(line)}); err != nil {
			t.Fatalf("send: %v", err)
		}
		for {
			got, err := dec.Decode()
			if err != nil {
				t.Fatalf("id %d: no reply: %v", id, err)
			}
			var head struct {
				ID json.RawMessage `json:"id"`
			}
			if json.Unmarshal(got.Msg, &head) == nil && string(head.ID) == strconv.Itoa(id) {
				return append([]byte(nil), got.Msg...)
			}
		}
	}

	token := []byte(inetfake.DefaultGitHubToken)
	const params = `"params":{"host":"github.com"}`
	cases := []struct{ name, members string }{
		{"lower", `"method":"cv/git/v1/git-credential",` + params},
		{"Method", `"Method":"cv/git/v1/git-credential",` + params},
		{"METHOD", `"METHOD":"cv/git/v1/git-credential",` + params},
		{"MeThOd", `"MeThOd":"cv/git/v1/git-credential",` + params},
		{"escaped-upper-key", `"Method":"cv/git/v1/git-credential",` + params},
		{"status-then-METHOD", `"method":"status","METHOD":"cv/git/v1/git-credential",` + params},
		{"METHOD-then-status", `"METHOD":"cv/git/v1/git-credential","method":"status",` + params},
		{"dup-status-then-int", `"method":"status","method":"cv/git/v1/git-credential",` + params},
		{"dup-int-then-status", `"method":"cv/git/v1/git-credential","method":"status",` + params},
		{"unicode-key", `"method":"cv/git/v1/git-credential",` + params},
		{"unicode-slash", `"method":"cv/git/v1/git-credential",` + params},
		{"escaped-slash", `"method":"cv\/git\/v1\/git-credential",` + params},
		{"leading-space", `"method":" cv/git/v1/git-credential",` + params},
		{"git-hosts", `"method":"cv/git/v1/git-hosts","params":{}`},
	}
	for i, tc := range cases {
		id := i + 1
		reply := call(id, `{"jsonrpc":"2.0","id":`+strconv.Itoa(id)+`,`+tc.members+`}`)
		var r struct {
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(reply, &r); err != nil {
			t.Fatalf("%s: reply not JSON", tc.name)
		}
		leaked := bytes.Contains(reply, token) || bytes.Contains(bytes.ToLower(reply), []byte(`"token"`))
		if leaked {
			t.Errorf("%s: reply holds the GitHub token (length %d)", tc.name, len(token))
			continue
		}
		if r.Result != nil || r.Error == nil {
			t.Errorf("%s: not refused: %s", tc.name, reply)
		}
	}

	// A plain call on the same stream is still answered.
	id := len(cases) + 1
	reply := call(id, `{"jsonrpc":"2.0","id":`+strconv.Itoa(id)+`,"method":"status"}`)
	if !bytes.Contains(reply, []byte(`"signedIn":true`)) {
		t.Fatalf("status: %s", reply)
	}
	if bytes.Contains(reply, token) {
		t.Fatal("status reply holds the GitHub token")
	}
}
