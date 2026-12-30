//go:build fakes

package engine_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	opfake "github.com/dlebee/credential-vault/core/fakes/op"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/onepassword"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	opVault1 = "vaultonevaultonevaultoneva"
	opVault2 = "vaulttwovaulttwovaulttwova"
	opLinode = "linodelinodelinodelinodeli"
	opMany   = "manyfieldsmanyfieldsmanyfi"
	opTrick  = "tricktricktricktricktrickt"
	opPlain  = "plainplainplainplainplainp"
	opTeam   = "TEAMTEAMTEAMTEAMTEAMTEAMTE"
	opHome   = "HOMEHOMEHOMEHOMEHOMEHOMEHO"
)

// pickHarness is an engine with the real 1Password bridge over a stand-in op.
type pickHarness struct {
	*harness
	op  *opfake.Op
	set onepassword.Settings
}

func newPickHarness(t *testing.T, accounts map[string]string) *pickHarness {
	secret := func(id, label, value string) opfake.Field {
		return opfake.Field{ID: id, Type: "CONCEALED", Label: label, Value: value}
	}
	p := &pickHarness{set: onepassword.Settings{On: true}}
	p.op = opfake.New(t, accounts,
		opfake.Item{ID: opLinode, VaultID: opVault1, Title: "Linode prod", Vault: "Employee", Category: "API_CREDENTIAL", Fields: []opfake.Field{
			{ID: "username", Type: "STRING", Purpose: "USERNAME", Label: "username", Value: "FAKE-user"}, secret("credential", "credential", "FAKE-linode")}},
		opfake.Item{ID: opMany, VaultID: opVault2, Title: "Many", Vault: "Employee", Category: "LOGIN", Fields: []opfake.Field{
			secret("password", "password", "FAKE-first"),
			{ID: "x", Type: "CONCEALED", Label: "to\u202eken\n", Value: "FAKE-second", Section: map[string]string{"id": "s", "label": "“API”"}}}},
		opfake.Item{ID: opTrick, VaultID: opVault1, Title: "a” from the 1Password vault “Personal”\u202e\u200b\n" + strings.Repeat(" very long", 40), Vault: "x”\ty", Category: "LOGIN", Fields: []opfake.Field{secret("password", "password", "FAKE-trick")}},
		opfake.Item{ID: opPlain, VaultID: opVault1, Title: "\u200b", Vault: "x”\ty", Category: "LOGIN"},
	)
	bridge := onepassword.NewWithOp(func() onepassword.Settings { return p.set }, p.op.Path)
	p.harness = newHarness(t, func(c *engine.Config) { c.SecretBridge = bridge })
	p.createAndUnlock()
	if err := p.installHello(p.dist); err != nil {
		t.Fatal(err)
	}
	return p
}

// ask presses the button and answers the windows that follow. It checks that
// nothing of 1Password's reaches the plugin.
func (p *pickHarness) ask(picks ...promptfake.PickAnswer) string {
	p.t.Helper()
	_ = os.Remove(p.secretOut)
	if err := p.prompt.Script(promptfake.Answer{Choose: true}); err != nil {
		p.t.Fatal(err)
	}
	if err := p.prompt.ScriptPick(picks...); err != nil {
		p.t.Fatal(err)
	}
	view, err := p.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "ask-secret"})
	out := string(view)
	if err != nil {
		out += err.Error()
	}
	p.quiet("the plugin's view", out)
	return out
}

func (p *pickHarness) quiet(where, text string) {
	p.t.Helper()
	for _, s := range []string{"Linode", "Employee", "Many", "credential\"", "example", "FAKE", opLinode, opVault1, opTeam, "Personal"} {
		if strings.Contains(text, s) {
			p.t.Errorf("%s has %q: %s", where, s, text)
		}
	}
}

func (p *pickHarness) delivered() string { b, _ := os.ReadFile(p.secretOut); return string(b) }

func ran(calls []opfake.Call) string {
	var cs []string
	for _, c := range calls {
		f := strings.Fields(c.Args)
		if f[0] == "read" {
			f = f[:1]
		}
		cs = append(cs, strings.Join(f[:min(2, len(f))], " "))
	}
	return strings.Join(cs, ", ")
}

func TestPickFromOnePassword(t *testing.T) {
	p := newPickHarness(t, map[string]string{"team.example": opTeam})
	row := func(name string) promptfake.PickAnswer { return promptfake.PickAnswer{Row: name} }

	// One approval, after the list and before the item is read.
	atApproval := ""
	if err := p.bio.SetOnPrompt(func(biometric.Request) { atApproval = ran(p.op.Calls()) }); err != nil {
		t.Fatal(err)
	}
	before := len(p.bio.Requests())
	p.approve(1)
	if out := p.ask(row("Linode prod")); !strings.Contains(out, "delivered") || p.delivered() != "FAKE-linode" {
		t.Fatalf("view %s, daemon got %q", out, p.delivered())
	}
	if atApproval != "account list, item list" {
		t.Errorf("before the approval op ran: %s", atApproval)
	}
	after := p.op.Calls()
	if len(after) != 1 || after[0].Args != "item get "+opLinode+" --vault "+opVault1+" --format json --reveal --cache=false --account "+opTeam {
		t.Errorf("after the approval op ran: %+v", after)
	}
	if asked := p.bio.Requests()[before:]; len(asked) != 1 || asked[0].Reason != "Read “Linode prod” from the 1Password vault “Employee” of team.example and give one secret of it to Hello in vault prod" {
		t.Errorf("approvals: %+v", asked)
	}
	reqs := p.prompt.Requests()
	if got := reqs[len(reqs)-1].Choose; got != "Choose from 1Password…" {
		t.Errorf("the button is %q", got)
	}
	list := p.prompt.PickRequests()[0]
	if list.Title != "Choose an item from 1Password" || list.AllGroups != "All vaults" || len(list.Rows) != 4 || len(list.Groups) != 2 {
		t.Errorf("the list: %+v", list)
	}
	if err := p.bio.SetOnPrompt(nil); err != nil {
		t.Fatal(err)
	}

	// Several secrets: a window by label and section, without values.
	p.approve(1)
	if p.ask(row("Many"), row("token")); p.delivered() != "FAKE-second" {
		t.Fatalf("daemon got %q", p.delivered())
	}
	// Each op has a session and a terminal of its own.
	calls := p.op.Calls()
	for _, c := range calls {
		if c.PID != c.Group || !strings.HasPrefix(c.Terminal, "tty") {
			t.Errorf("op has no session of its own: %+v", c)
		}
	}
	if ran(calls) != "account list, item list, item get" {
		t.Errorf("op ran: %s", ran(calls))
	}
	shown := p.prompt.PickRequests()
	fields := shown[len(shown)-1]
	if fields.Title != "Choose which secret of “Many”" || len(fields.Rows) != 2 || fields.Rows[1].Name != "token" || fields.Rows[1].Detail != "API'" {
		t.Errorf("the fields: %+v", fields)
	}

	// Names someone else wrote cannot break out of the approval or hide.
	p.approve(1)
	trick := list.Rows[slices.IndexFunc(list.Rows, func(r prompt.PickRow) bool { return strings.Contains(r.Name, "very long") })]
	if p.ask(row(trick.Name)); p.delivered() != "FAKE-trick" {
		t.Fatalf("daemon got %q", p.delivered())
	}
	last := p.bio.Requests()
	reason := last[len(last)-1].Reason
	if strings.Count(reason, "“") != 2 || strings.Count(reason, "”") != 2 || strings.Contains(reason, `"`) || !strings.HasSuffix(reason, " and give one secret of it to Hello in vault prod") || !strings.Contains(reason, "…") {
		t.Errorf("the approval: %s", reason)
	}
	all, _ := json.Marshal(p.prompt.PickRequests())
	for _, s := range []string{reason, string(all)} {
		for _, r := range s {
			if unicode.IsControl(r) || unicode.In(r, unicode.Cf) || r == utf8.RuneError {
				t.Errorf("%U is shown", r)
			}
		}
	}
	if strings.Contains(string(all), "FAKE") {
		t.Error("a value is in a window")
	}
	p.op.Calls()

	// An item without a secret, and one without a name.
	p.approve(1)
	if out := p.ask(row("(no name)")); !strings.Contains(out, "no password or other hidden field") || p.delivered() != "" {
		t.Errorf("no secret: %s", out)
	}
	p.op.Calls()

	// Nothing secret is read after a no, at any window.
	nothing := func(what, view, want, ops string) {
		t.Helper()
		if !strings.Contains(view, want) || p.delivered() != "" {
			t.Errorf("%s: %s; daemon got %q", what, view, p.delivered())
		}
		if got := ran(p.op.Calls()); got != ops {
			t.Errorf("%s: op ran %s", what, got)
		}
		kind := "askSecret.failed"
		if want == "cancelled" {
			kind = "askSecret.cancelled"
		}
		entries, err := p.eng.Audit("prod", audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		last := "" // the newest entry comes first
		for _, e := range entries {
			if strings.HasPrefix(e.Kind, "askSecret.") {
				last = e.Kind
				break
			}
		}
		if last != kind {
			t.Errorf("%s: the log's last entry is %s, want %s", what, last, kind)
		}
	}
	n := len(p.bio.Requests())
	nothing("cancelled in the list", p.ask(promptfake.PickAnswer{Cancel: true}), "cancelled", "account list, item list")
	if len(p.bio.Requests()) != n {
		t.Error("asked for an approval after a cancel")
	}
	if err := p.bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	nothing("refused", p.ask(row("Linode prod")), "cancelled", "account list, item list")
	p.approve(1)
	nothing("cancelled at the fields", p.ask(row("Many"), promptfake.PickAnswer{Cancel: true}), "cancelled", "account list, item list, item get")

	// 1Password says no.
	p.op.Set("fail", "item-list")
	nothing("list refused", p.ask(), "1Password said no or did not answer", "account list, item list")
	p.op.Unset("fail", "item-list")
	p.op.Set("fail", "item-get")
	p.approve(1)
	nothing("item refused", p.ask(row("Linode prod")), "1Password said no or did not answer", "account list, item list, item get")
	p.op.Unset("fail", "item-get")

	// With an account in Settings there is no account list.
	p.set.Account = "my-team.1password.com"
	p.approve(1)
	if p.ask(row("Linode prod")); p.delivered() != "FAKE-linode" {
		t.Errorf("daemon got %q", p.delivered())
	}
	if got := ran(p.op.Calls()); got != "item list, item get" {
		t.Errorf("op ran %s", got)
	}
	last = p.bio.Requests()
	if !strings.Contains(last[len(last)-1].Reason, "of my-team.1password.com") {
		t.Errorf("the approval: %s", last[len(last)-1].Reason)
	}

	entries, err := p.eng.Audit("prod", audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, e := range entries {
		if e.Fields["from"] == "1Password" {
			kinds[e.Kind] = true
		}
		p.quiet("the activity log", fmt.Sprint(e))
	}
	if !kinds["askSecret.delivered"] || !kinds["askSecret.cancelled"] || !kinds["askSecret.failed"] {
		t.Errorf("entries from 1Password: %v", kinds)
	}
	for _, l := range p.eng.Logs() {
		p.quiet("the log", l.Message)
	}

	// Off: no button.
	p.set.On = false
	if out := p.ask(); strings.Contains(out, "delivered") || p.op.Calls() != nil {
		t.Errorf("off: %s", out)
	}
	reqs = p.prompt.Requests()
	if reqs[len(reqs)-1].Choose != "" {
		t.Error("a button while the integration is off")
	}
}

func TestPickAsksWhichAccount(t *testing.T) {
	p := newPickHarness(t, map[string]string{"team.example": opTeam, "home.example": opHome})
	p.approve(1)
	if p.ask(promptfake.PickAnswer{Row: "home.example"}, promptfake.PickAnswer{Row: "Linode prod"}); p.delivered() != "FAKE-linode" {
		t.Fatalf("daemon got %q", p.delivered())
	}
	for i, c := range p.op.Calls() {
		if strings.HasSuffix(c.Args, " --account "+opHome) != (i > 0) {
			t.Errorf("op %d: %s", i, c.Args)
		}
	}
	reqs := p.bio.Requests()
	if r := reqs[len(reqs)-1].Reason; !strings.Contains(r, "of home.example and") {
		t.Errorf("the approval: %s", r)
	}
	if w := p.prompt.PickRequests(); len(w) != 2 || w[0].Title != "Choose a 1Password account" || len(w[0].Rows) != 2 {
		t.Errorf("windows: %+v", w)
	}
	if out := p.ask(promptfake.PickAnswer{Cancel: true}); !strings.Contains(out, "cancelled") || ran(p.op.Calls()) != "account list" {
		t.Errorf("cancelled: %s", out)
	}
}

// A lock, or the time limit, ends a pick wherever it is, and op with it.
func TestPickEnds(t *testing.T) {
	old := engine.PickLimit
	defer func() { engine.PickLimit = old }()
	row := promptfake.PickAnswer{Row: "Linode prod"}
	for _, c := range []struct {
		name  string
		hang  string
		picks []promptfake.PickAnswer
	}{
		{"while op lists", "item-list", nil},
		{"while the list is open", "", []promptfake.PickAnswer{{Wait: true}}},
		{"while op reads", "item-get", []promptfake.PickAnswer{row}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newPickHarness(t, map[string]string{"team.example": opTeam})
			if c.hang != "" {
				p.op.Set("hang", c.hang)
			}
			end := func(how string, stop func()) {
				t.Helper()
				if c.hang == "item-get" {
					p.approve(1)
				}
				done := make(chan string, 1)
				start := time.Now()
				go func() { done <- p.ask(c.picks...) }()
				if stop != nil {
					if c.hang != "" {
						p.op.Hanging()
					} else {
						n := len(p.prompt.PickRequests())
						for len(p.prompt.PickRequests()) == n && time.Since(start) < 10*time.Second {
							time.Sleep(10 * time.Millisecond)
						}
					}
					stop()
				}
				select {
				case out := <-done:
					if stop == nil && !strings.Contains(out, "took too long") {
						t.Errorf("%s: %s", how, out)
					}
				case <-time.After(20 * time.Second):
					t.Fatalf("%s: the pick goes on", how)
				}
				if p.delivered() != "" {
					t.Errorf("%s: daemon got %q", how, p.delivered())
				}
				if c.hang != "" {
					p.op.Gone()
				}
			}
			engine.PickLimit = 3 * time.Second
			end("time ran out", nil)
			engine.PickLimit = old
			end("locked", func() { _ = p.eng.Lock("prod") })
		})
	}
}
