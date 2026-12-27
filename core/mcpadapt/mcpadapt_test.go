package mcpadapt

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/fido2"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/vaults"
)

// A refusal is known by what the error is, whatever its words: a security
// key that was not touched or declined on the key is a refusal like a
// cancelled Touch ID, and an error with no meaning of its own is "failed"
// without its text.
func TestUnlockErrorGoesByTheErrorNotItsText(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want error
	}{
		"touch id cancelled":       {fmt.Errorf("vaults: approval %s: %w", biometric.Cancelled, vaults.ErrNotApproved), mcp.ErrDenied},
		"touch id timed out":       {fmt.Errorf("vaults: approval %s: %w", biometric.TimedOut, vaults.ErrNotApproved), mcp.ErrTimeout},
		"key store prompt ran out": {fmt.Errorf("vaults: unlock prod: %w (timedout)", vaults.ErrNotApproved), mcp.ErrTimeout},
		"key store prompt refused": {fmt.Errorf("vaults: unlock prod: %w (cancelled)", vaults.ErrNotApproved), mcp.ErrDenied},
		"key not touched":          {fmt.Errorf("vaults: unlock prod: %w: %w", vaults.ErrNotApproved, fido2.ErrNotTouched), mcp.ErrDenied},
		"declined on the key":      {fmt.Errorf("unlock: %w: %w", vaults.ErrChosenMethod, fmt.Errorf("%w: %w", vaults.ErrRuleNotMet, fido2.ErrDeclined)), mcp.ErrDenied},
		"rule not met":             {fmt.Errorf("unlock: %w", vaults.ErrRuleNotMet), mcp.ErrDenied},
		"another unlock under way": {engine.ErrUnlockInProgress, mcp.ErrBusy},
		"the person took over":     {fmt.Errorf("x: %w", engine.ErrSuperseded), mcp.ErrBusy},
		"no vault":                 {fmt.Errorf("vaults: %w", vaults.ErrNotFound), mcp.ErrNoVault},
		"method not in the rule":   {fmt.Errorf("vaults: fido2-9: %w", vaults.ErrNotInRule), mcp.ErrBadMethod},
		"withdrawn":                {fmt.Errorf("vaults: approval: %w", context.Canceled), context.Canceled},
		// Words that used to be read as a refusal or a timeout mean nothing.
		"text says cancel":    {errors.New("vm: start cancelled by the hypervisor at /Users/x/.cv/vaults/prod"), mcp.ErrFailed},
		"text says timed out": {errors.New("vm: agent timed out"), mcp.ErrFailed},
		"text says not found": {errors.New("open /Users/x/.cv/vaults/prod/disk.img: file not found"), mcp.ErrFailed},
	} {
		got := UnlockError(c.err)
		if !errors.Is(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
		if errors.Is(c.want, mcp.ErrFailed) && got.Error() != mcp.ErrFailed.Error() {
			t.Errorf("%s: the engine's words were kept: %v", name, got)
		}
	}
	if UnlockError(nil) != nil || ExtendError(nil) != nil || RuleError(nil) != nil {
		t.Fatal("no error became one")
	}
	if got := ExtendError(fmt.Errorf("vaults: extend prod: %w", vaults.ErrLocked)); !errors.Is(got, mcp.ErrLocked) {
		t.Fatalf("locked: %v", got)
	}
	if got := ExtendError(fmt.Errorf("vaults: extend prod: %w: %w", vaults.ErrNotApproved, fido2.ErrDeclined)); !errors.Is(got, mcp.ErrDenied) {
		t.Fatalf("declined extension: %v", got)
	}
}

func TestRuleError(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want error
	}{
		"blocked":   {fmt.Errorf("rules: add: %w", rules.ErrBlocked), mcp.ErrRuleBlocked},
		"declined":  {fmt.Errorf("rules: approval cancelled: %w", rules.ErrNotApproved), mcp.ErrDenied},
		"timed out": {fmt.Errorf("rules: approval %s: %w", biometric.TimedOut, rules.ErrNotApproved), mcp.ErrTimeout},
		"key":       {fmt.Errorf("rules: %w: %w", vaults.ErrNotApproved, fido2.ErrNotTouched), mcp.ErrDenied},
	} {
		if got := RuleError(c.err); !errors.Is(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	bad := fmt.Errorf("rules: add: %w", rules.ErrIP)
	if got := RuleError(bad); got != bad {
		t.Fatalf("the rule store's own refusal was changed: %v", got)
	}
}

// A rule is removed for the pairing id first, then for the name, which is
// what a record from before ids were kept has.
func TestRemoveRuleTriesTheIDThenTheName(t *testing.T) {
	var tried []string
	remove := func(found string) func(vault, host, who string) error {
		return func(_, _, who string) error {
			tried = append(tried, who)
			if who == found {
				return nil
			}
			return fmt.Errorf("rules: remove: %w", rules.ErrNoRule)
		}
	}
	by := mcp.Caller{ID: "p1", Name: "Claude"}
	for found, want := range map[string]string{"p1": "p1", "Claude": "p1 Claude"} {
		tried = nil
		if err := RemoveRule(remove(found), "prod", "a.example.com", by); err != nil {
			t.Fatalf("%s: %v", found, err)
		}
		if got := fmt.Sprint(tried); got != "["+want+"]" {
			t.Fatalf("tried %v, want %s", tried, want)
		}
	}
	if err := RemoveRule(remove("nobody"), "prod", "a.example.com", by); !errors.Is(err, mcp.ErrNoRule) {
		t.Fatalf("no rule: %v", err)
	}
	if err := RemoveRule(remove(""), "prod", "a.example.com", mcp.Caller{}); err == nil {
		t.Fatal("a caller without an id or a name removed a rule")
	}
}

type bannerLog struct {
	mu     sync.Mutex
	events []string
}

func (l *bannerLog) pending(vault, app, _ string) {
	l.mu.Lock()
	l.events = append(l.events, "pending "+vault+" "+app)
	l.mu.Unlock()
}

func (l *bannerLog) done(vault string) {
	l.mu.Lock()
	l.events = append(l.events, "done "+vault)
	l.mu.Unlock()
}

func (l *bannerLog) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return fmt.Sprint(l.events)
}

// The banner of a vault belongs to one approval. A second app asking for
// the same vault gets no banner, and ending its request takes nothing
// down: the first app's banner stays until the first app's prompt ends.
func TestBannerBelongsToOneApproval(t *testing.T) {
	log := &bannerLog{}
	b := &Banner{Pending: log.pending, Done: log.done}
	showA, endA, ok := b.Begin("prod", "A", "why")
	if !ok {
		t.Fatal("the first approval did not get the banner")
	}
	showA()
	showA()
	showB, endB, ok := b.Begin("prod", "B", "why")
	if ok {
		t.Fatal("a second approval took the banner of the first")
	}
	showB()
	endB()
	// Another vault is not held up.
	showDev, endDev, ok := b.Begin("dev", "B", "why")
	if !ok {
		t.Fatal("another vault was held up")
	}
	showDev()
	if got := log.all(); got != "[pending prod A pending dev B]" {
		t.Fatalf("events %s", got)
	}
	endA()
	endA()
	endDev()
	if got := log.all(); got != "[pending prod A pending dev B done prod done dev]" {
		t.Fatalf("events %s", got)
	}
	// The vault is free again.
	if _, end, ok := b.Begin("prod", "B", "why"); !ok {
		t.Fatal("the vault stayed taken")
	} else {
		end()
	}
}

// A banner is shown only when its request says its own prompt is going
// up, at that moment and not after a wait. A request that is turned away
// (another unlock of the vault is under way) never says so: it shows
// nothing however long it takes to come back, and takes nothing down. A
// request that ended does not show a banner afterwards.
func TestBannerIsShownOnlyWhenTheRequestIsTaken(t *testing.T) {
	log := &bannerLog{}
	b := &Banner{Pending: log.pending, Done: log.done}
	_, end, ok := b.Begin("prod", "B", "why")
	if !ok {
		t.Fatal("not free")
	}
	// Turned away slowly: far longer than any fixed wait would cover.
	time.Sleep(150 * time.Millisecond)
	end()
	if got := log.all(); got != "[]" {
		t.Fatalf("a request that was turned away showed a banner: %s", got)
	}
	show, end, ok := b.Begin("prod", "A", "why")
	if !ok {
		t.Fatal("not free")
	}
	show()
	if got := log.all(); got != "[pending prod A]" {
		t.Fatalf("the banner was not up at once: %s", got)
	}
	end()
	show()
	if got := log.all(); got != "[pending prod A done prod]" {
		t.Fatalf("events %s", got)
	}
}
