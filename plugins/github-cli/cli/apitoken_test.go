package main

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

// changingGH is a vault's gh whose token changes when it switches or signs
// out. during runs in the middle of a named command, before it takes effect.
type changingGH struct {
	mu     sync.Mutex
	token  string
	fail   bool
	during map[string]func()
}

func (g *changingGH) Run(_ context.Context, req RunRequest) (RunResult, error) {
	name := req.Args[1]
	g.mu.Lock()
	token, during := g.token, g.during[name]
	delete(g.during, name) // once
	g.mu.Unlock()
	if during != nil {
		during()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case name == "token" && token == "":
		return RunResult{ExitCode: 1, Stderr: []byte("no oauth token")}, nil
	case name == "token":
		return RunResult{Stdout: []byte(token + "\n")}, nil
	case name == "status":
		return RunResult{Stdout: []byte(`{"hosts":{"github.com":[{"active":true,"host":"github.com","login":"a"}]}}`)}, nil
	case name == "switch":
		g.token = "token-b"
	case name == "logout":
		g.token = ""
	}
	if g.fail {
		return RunResult{ExitCode: 1, Stderr: []byte("failed late")}, nil
	}
	return RunResult{}, nil
}

// A request on gh's socket while gh switches or signs out does not make the
// previous token outlive the change, also when gh reports a failure.
func TestTokenAfterAChange(t *testing.T) {
	for method, want := range map[string]string{"switch": "token-b", "logout": "", "uninstall": ""} {
		for _, fail := range []bool{false, true} {
			gh := &changingGH{token: "token-a", fail: fail}
			d := &daemon{cfg: config{Vault: "prod", Runner: gh}}
			command := strings.Replace(method, "uninstall", "logout", 1)
			gh.during = map[string]func(){command: func() {
				if tok, err := d.apiTokenFor(context.Background()); err != nil || tok != "token-a" {
					t.Errorf("%s: during it: %q %v", method, tok, err)
				}
			}}
			if _, rpcErr := d.dispatch(context.Background(), rpcRequest{Method: method, Params: json.RawMessage(`{"user":"a"}`)}); (rpcErr != nil) != fail {
				t.Fatalf("%s: %+v", method, rpcErr)
			}
			if tok, _ := d.apiTokenFor(context.Background()); tok != want {
				t.Errorf("%s (failed: %v): the next request got %q, want %q", method, fail, tok, want)
			}
		}
	}
}

// A token whose reading began before a change is neither used nor kept: a
// sign-in, switch or sign-out that ends meanwhile is asked for again.
func TestTokenReadAcrossAChange(t *testing.T) {
	gh := &changingGH{token: "token-a"}
	d := &daemon{cfg: config{Vault: "prod", Runner: gh}}
	d.login.changed = func() { d.apiTok.forget() } // as serve sets it
	for next, change := range map[string]func(){
		"token-b": func() {
			_, _ = d.dispatch(context.Background(), rpcRequest{Method: "switch", Params: json.RawMessage(`{"user":"b"}`)})
		},
		"token-c": func() {
			gh.mu.Lock()
			gh.token = "token-c"
			gh.mu.Unlock()
			d.login.ended(LoginState{State: loginIdle})
		},
	} {
		d.apiTok.forget()
		gh.mu.Lock()
		gh.token, gh.during = "token-a", map[string]func(){"token": change}
		gh.mu.Unlock()
		for _, when := range []string{"the request that was waiting", "the next request"} {
			if tok, err := d.apiTokenFor(context.Background()); err != nil || tok != next {
				t.Errorf("%s got %q %v, want %q", when, tok, err, next)
			}
		}
	}
}
