//go:build fakes

// Command cv-fakekey is a TEST BENCH, not part of the product: an
// interactive terminal where you play a fake Touch ID and two fake FIDO2
// security keys against the real unlock rule code. Everything is fake and
// local: a software enclave and software keys in memory, data in a throw-away
// sandbox folder that is emptied at each start. It reads nothing from the
// real app's folder or settings and has no way to talk to real hardware.
// It exists only under the "fakes" build tag, so no release build has it.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	keyfake "github.com/dlebee/credential-vault/core/fakes/fido2"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/vaults"
)

const banner = "=== FAKE FIDO2 KEY TEST BENCH: nothing here is real, nothing here protects anything ==="

type bench struct {
	in      *bufio.Reader
	out     io.Writer
	root    string
	m       *vaults.Manager
	enc     *sealfake.Enclave
	keys    map[string]*keyfake.Key // "A", "B"
	tok     *keyfake.Token
	touchID string // ask, on, off
	touchM  map[string]string
	code    string
}

func main() {
	root := flag.String("root", "", "sandbox folder (default ~/.cache/"+nameStart+"); must start with "+nameStart)
	check := flag.Bool("check", false, "check the sandbox folder and exit")
	flag.Parse()
	if *root == "" {
		r, err := defaultRoot()
		if err != nil {
			fatal(err)
		}
		*root = r
	}
	if err := prepare(*root, realRoots()); err != nil {
		fatal(fmt.Errorf("refusing to start: %w", err))
	}
	if *check {
		fmt.Println("sandbox ok:", *root)
		return
	}
	b := &bench{in: bufio.NewReader(os.Stdin), out: os.Stdout, root: *root, touchID: "ask", touchM: map[string]string{"A": "ask", "B": "ask"}}
	b.build()
	b.say("%s", banner)
	b.say("sandbox: %s (emptied at every start; real app data is never read)", b.root)
	b.say("type 'help'. Start with: setup, create dev, enroll keyA A, rule 2 touchid keyA, unlock dev")
	b.loop()
}

func fatal(err error) { fmt.Fprintln(os.Stderr, "cv-fakekey:", err); os.Exit(1) }

func (b *bench) say(f string, a ...any) { fmt.Fprintf(b.out, f+"\n", a...) }

// line prints a prompt and reads one answer; ok is false at end of input.
func (b *bench) line(prompt string) (string, bool) {
	fmt.Fprint(b.out, prompt)
	s, err := b.in.ReadString('\n')
	if err != nil && s == "" {
		fmt.Fprintln(b.out)
		return "", false
	}
	return strings.TrimSpace(s), true
}

// yes asks a touch-style question: Enter or y touches, anything else not.
func (b *bench) yes(prompt string) bool {
	s, ok := b.line(prompt + " [Enter = yes, n = no] ")
	return ok && (s == "" || strings.EqualFold(s, "y") || strings.EqualFold(s, "yes"))
}

// approver is the fake Touch ID: it asks you.
type approver struct{ b *bench }

func (a approver) decide(reason string) bool {
	switch a.b.touchID {
	case "on":
		return true
	case "off":
		return false
	}
	return a.b.yes(fmt.Sprintf("  [FAKE Touch ID] %q. Approve?", reason))
}

func (a approver) Approve(_ context.Context, r sealer.Request) (sealer.Result, error) {
	if a.decide(r.Reason) {
		return sealer.Result{Decision: sealer.Approved}, nil
	}
	return sealer.Result{Decision: sealer.Cancelled}, nil
}

type bioApprover struct{ approver }

func (a bioApprover) Approve(_ context.Context, r biometric.Request) (biometric.Result, error) {
	if a.decide(r.Reason) {
		return biometric.Approved, nil
	}
	return biometric.Cancelled, nil
}

func (b *bench) build() {
	b.enc = sealfake.New(approver{b})
	b.keys = map[string]*keyfake.Key{"A": keyfake.NewKey(), "B": keyfake.NewKey()}
	for name, k := range b.keys {
		name := name
		k.Ask = func(_ context.Context, op string) bool {
			switch b.touchM[name] {
			case "on":
				return true
			case "off":
				return false
			}
			return b.yes(fmt.Sprintf("  [FAKE KEY %s] blinking: touch it to %s?", name, op))
		}
	}
	b.tok = keyfake.New(b.keys["A"], b.keys["B"])
	b.open()
}

// open is an app start on the same files, keeping the fake enclave and keys
// (which a real Mac keeps in hardware).
func (b *bench) open() {
	m, err := vaults.Open(vaults.Config{
		Root: b.root, Sealer: b.enc, Approver: bioApprover{approver{b}},
		SecurityKeys: b.tok,
		SecurityKeyPIN: func(_ context.Context, retries int) (string, error) {
			s, ok := b.line(fmt.Sprintf("  [FAKE KEY] PIN (%d tries left): ", retries))
			if !ok {
				return "", errors.New("no PIN given")
			}
			return s, nil
		},
	})
	if err != nil {
		fatal(err)
	}
	b.m = m
}

const help = `setup                         first start: recovery code, rule "Touch ID alone"
create <vault> / vaults       make a vault / list them
unlock <vault> / lock <vault> open (asks the current rule) / close
enroll <id> <A|B>             register fake key A or B as method <id> (one touch)
rule <k> <slot> [<slot>...]   any k of the slots; a slot is ids joined by commas
                              e.g.  rule 2 touchid keyA,keyB   (key with a spare)
status                        the rule, the methods, the fake keys
keys                          fake key states
plug|unplug <A|B>             connect or remove a fake key
touch <A|B> ask|on|off        how the key answers a touch (ask = you decide)
touchid ask|on|off            how fake Touch ID answers
pin <A|B> <pin>|none          give the key a PIN, or clear it
reset <A|B>                   factory-reset the key (its credentials are gone)
reset-rule                    replace the rule with the recovery code (lost key), back to Touch ID alone
restart                       reopen the app on the same files
help, quit`

func (b *bench) loop() {
	for {
		s, ok := b.line("[FAKE] > ")
		if !ok {
			return
		}
		f := strings.Fields(s)
		if len(f) == 0 {
			continue
		}
		if f[0] == "quit" || f[0] == "exit" {
			return
		}
		if err := b.run(f); err != nil {
			b.say("  error: %v", err)
		}
	}
}

func (b *bench) key(s string) (*keyfake.Key, error) {
	k, ok := b.keys[strings.ToUpper(s)]
	if !ok {
		return nil, errors.New("the keys are A and B")
	}
	return k, nil
}

func (b *bench) run(f []string) error {
	ctx := context.Background()
	arg := func(i int) string {
		if i < len(f) {
			return f[i]
		}
		return ""
	}
	switch f[0] {
	case "help", "?":
		b.say("%s", help)
	case "setup":
		return b.m.Setup(ctx, func(c string) error { b.code = c; b.say("  recovery code (fake, kept in memory): %s", c); return nil }, func(string) error { return nil })
	case "create":
		_, err := b.m.Create(ctx, arg(1), vaults.Options{})
		if err == nil {
			b.say("  created %s", arg(1))
		}
		return err
	case "vaults":
		vs, err := b.m.List()
		for _, v := range vs {
			b.say("  %s  %v", v.Name, v.State)
		}
		return err
	case "unlock":
		k, err := b.m.Unlock(ctx, arg(1), "FAKE bench: open "+arg(1), time.Minute)
		if err != nil {
			return err
		}
		h := sha256.Sum256(k)
		b.say("  %s is open (disk key fingerprint %x: the same after any rule change)", arg(1), h[:4])
	case "lock":
		return b.m.Lock(arg(1))
	case "enroll":
		kk, err := b.key(arg(2))
		if err != nil {
			return err
		}
		// Enrolment uses the first plugged key: unplug the other for it.
		wasA, wasB := b.keys["A"].Plugged, b.keys["B"].Plugged
		defer func() { b.keys["A"].Plugged, b.keys["B"].Plugged = wasA, wasB }()
		for _, o := range b.keys {
			o.Plugged = o == kk
		}
		if !kk.Plugged {
			return errors.New("that key is unplugged")
		}
		if err := b.m.EnrollSecurityKey(ctx, arg(1), "fake key "+strings.ToUpper(arg(2))); err != nil {
			return err
		}
		b.say("  registered %s. It is not in the rule yet: use 'rule'.", arg(1))
	case "rule":
		k, err := strconv.Atoi(arg(1))
		if err != nil || len(f) < 3 {
			return errors.New("usage: rule <k> <slot> [<slot>...]")
		}
		var slots [][]string
		for _, s := range f[2:] {
			slots = append(slots, strings.Split(s, ","))
		}
		if err := b.m.SetUnlockRule(ctx, "FAKE bench: change the rule", k, slots); err != nil {
			return err
		}
		b.say("  rule is now: any %d of %v", k, slots)
	case "reset-rule":
		if b.code == "" {
			return errors.New("no recovery code: run setup first")
		}
		if err := b.m.ResetUnlockRule(ctx, b.code, 1, [][]string{{vaults.MethodTouchID}}); err != nil {
			return err
		}
		b.say("  rule replaced with the recovery code: Touch ID alone")
	case "status":
		info, ruled, err := b.m.UnlockRule()
		if err != nil {
			return err
		}
		if !ruled {
			b.say("  no unlock rule yet (run setup)")
		} else {
			b.say("  rule: any %d of %v", info.K, info.Slots)
			for _, m := range info.Methods {
				b.say("  method %s (%s)", m.ID, m.Kind)
			}
		}
		b.keysLine()
	case "keys":
		b.keysLine()
	case "plug", "unplug":
		k, err := b.key(arg(1))
		if err != nil {
			return err
		}
		k.Plugged = f[0] == "plug"
	case "touch":
		if _, err := b.key(arg(1)); err != nil {
			return err
		}
		if !oneOf(arg(2), "ask", "on", "off") {
			return errors.New("usage: touch <A|B> ask|on|off")
		}
		b.touchM[strings.ToUpper(arg(1))] = arg(2)
	case "touchid":
		if !oneOf(arg(1), "ask", "on", "off") {
			return errors.New("usage: touchid ask|on|off")
		}
		b.touchID = arg(1)
	case "pin":
		k, err := b.key(arg(1))
		if err != nil {
			return err
		}
		if arg(2) == "none" {
			k.SetPIN("")
		} else if arg(2) != "" {
			k.SetPIN(arg(2))
		} else {
			return errors.New("usage: pin <A|B> <pin>|none")
		}
	case "reset":
		k, err := b.key(arg(1))
		if err != nil {
			return err
		}
		k.Reset()
	case "restart":
		b.open()
		b.say("  reopened on the same files")
	default:
		return fmt.Errorf("unknown command %q (try help)", f[0])
	}
	return nil
}

func (b *bench) keysLine() {
	names := make([]string, 0, 2)
	for n := range b.keys {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		k := b.keys[n]
		b.say("  key %s: plugged=%v touch=%s retries=%d touches so far=%d", n, k.Plugged, b.touchM[n], k.Retries(), k.Touches)
	}
	b.say("  fake Touch ID: %s", b.touchID)
}

func oneOf(s string, opts ...string) bool {
	for _, o := range opts {
		if s == o {
			return true
		}
	}
	return false
}
