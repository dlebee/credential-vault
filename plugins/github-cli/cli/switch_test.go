package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func answerOK(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{}") }

// While "gh in Terminal" is off, nothing is served on gh's socket: the
// vault's gh is not asked for the token and nothing is sent to GitHub. Git's
// own way to the token stays open.
func TestSwitchedOff(t *testing.T) {
	const token = "gho_vaultTokenForTestsOnly000000000"
	asked := &atomic.Int32{}
	runner := countingRunner{tokenRunner{token: token}, asked}
	mac := newMacSwitch(filepath.Join(t.TempDir(), "c"))
	c, got := proxyFixtureSwitch(t, runner, mac, answerOK)
	d := &daemon{cfg: config{Vault: "prod", Runner: runner}, mac: mac}
	say := func(params string) string {
		return string(d.handleRPC(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"macSwitch","params":`+params+`}`)))
	}
	if r := say(`{"on":true}`); !strings.Contains(r, `"on":true`) {
		t.Fatalf("on: %s", r)
	}
	if resp, body := send(t, c, "GET", "http://api.github.com/user"); resp.StatusCode != 200 {
		t.Fatalf("on: %d %s", resp.StatusCode, body)
	}
	before, sent := asked.Load(), len(got.reqs)
	if r := say(`{"on":false}`); !strings.Contains(r, `"on":false`) {
		t.Fatalf("off: %s", r)
	}
	for _, url := range []string{"http://api.github.com/user", "http://uploads.github.com/x", "http://github.com/login"} {
		resp, body := send(t, c, "GET", url)
		var said struct{ Message string }
		if resp.StatusCode != http.StatusForbidden || json.Unmarshal([]byte(body), &said) != nil || !strings.Contains(said.Message, "gh in Terminal is switched off for vault prod") {
			t.Errorf("%s: %d %s", url, resp.StatusCode, body)
		}
	}
	if asked.Load() != before || len(got.reqs) != sent {
		t.Error("the token was read, or GitHub was asked, while off")
	}
	if tok, err := readToken(context.Background(), d.cfg, "github.com"); err != nil || tok != token {
		t.Errorf("the vault's own way to the token: %v", err)
	}
	// Without a clear word nothing changes.
	for _, params := range []string{`{}`, `null`, `{"on":"yes"}`} {
		if r := say(params); !strings.Contains(r, `"error"`) {
			t.Errorf("%s: %s", params, r)
		}
	}
	if mac.isOn(context.Background()) {
		t.Error("switched on by a call that did not say so")
	}
}

// A daemon the app has not spoken to yet serves nothing, but a request
// waits a little for the app's word, so gh works right after an unlock.
func TestSwitchNotToldYet(t *testing.T) {
	mac := newMacSwitch(filepath.Join(t.TempDir(), "c"))
	c, got := proxyFixtureSwitch(t, tokenRunner{token: "gho_x"}, mac, answerOK)
	mac.wait = 50 * time.Millisecond
	if resp, body := send(t, c, "GET", "http://api.github.com/user"); resp.StatusCode != http.StatusForbidden || len(got.reqs) != 0 {
		t.Fatalf("not told: %d %s", resp.StatusCode, body)
	}

	mac = newMacSwitch(filepath.Join(t.TempDir(), "c"))
	c, _ = proxyFixtureSwitch(t, tokenRunner{token: "gho_x"}, mac, answerOK)
	time.AfterFunc(200*time.Millisecond, func() { _ = mac.set(true) })
	if resp, body := send(t, c, "GET", "http://api.github.com/user"); resp.StatusCode != 200 {
		t.Fatalf("told while waiting: %d %s", resp.StatusCode, body)
	}
}

// A daemon that is started again while the vault is open keeps the state the
// app last gave. Another control socket, as after an unlock, knows nothing.
func TestSwitchAfterARestart(t *testing.T) {
	control := filepath.Join(t.TempDir(), "c")
	state := func(control string) (known, on bool) {
		s := newMacSwitch(control)
		return s.known, s.on
	}
	if err := newMacSwitch(control).set(true); err != nil {
		t.Fatal(err)
	}
	if known, on := state(control); !known || !on {
		t.Errorf("on: known %v, on %v", known, on)
	}
	if known, on := state(filepath.Join(t.TempDir(), "c")); known || on {
		t.Errorf("a new vault machine: known %v, on %v", known, on)
	}
	if err := newMacSwitch(control).set(false); err != nil {
		t.Fatal(err)
	}
	if _, on := state(control); on {
		t.Error("off was forgotten")
	}
}
