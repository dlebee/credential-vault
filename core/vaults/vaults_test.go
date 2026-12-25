//go:build fakes

package vaults_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/core/vaults"
)

var codePattern = regexp.MustCompile(`^[a-z]{3,8}(?: [a-z]{3,8}){11}$`)

// bridge feeds the sealer fake from the biometric fake, so one script
// drives both Touch ID paths.
type bridge struct {
	a biometric.Approver
}

func (b bridge) Approve(ctx context.Context, req sealer.Request) (sealer.Result, error) {
	res, err := b.a.Approve(ctx, biometric.Request{Vault: req.Vault, Reason: req.Reason})
	if err != nil {
		return sealer.Result{}, err
	}
	switch res {
	case biometric.Approved:
		return sealer.Result{Decision: sealer.Approved}, nil
	case biometric.TimedOut:
		return sealer.Result{Decision: sealer.TimedOut}, nil
	default:
		return sealer.Result{Decision: sealer.Cancelled}, nil
	}
}

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	c    *fakeClock
	when time.Time
	fn   func()
	done bool
}

func newFakeClock(now time.Time) *fakeClock {
	return &fakeClock{now: now.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, fn func()) vaults.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, when: c.now.Add(d), fn: fn}
	c.timers = append(c.timers, t)
	return t
}

func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	if t.done {
		return false
	}
	t.done = true
	return true
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []*fakeTimer
	keep := c.timers[:0]
	for _, t := range c.timers {
		if t.done {
			continue
		}
		if !t.when.After(c.now) {
			t.done = true
			due = append(due, t)
			continue
		}
		keep = append(keep, t)
	}
	c.timers = keep
	sort.SliceStable(due, func(i, j int) bool { return due[i].when.Before(due[j].when) })
	c.mu.Unlock()
	for _, t := range due {
		t.fn()
	}
}

var _ vaults.Clock = (*fakeClock)(nil)

type fix struct {
	t     *testing.T
	root  string
	m     *vaults.Manager
	bio   *biofake.Approver
	enc   *sealfake.Enclave
	clock *fakeClock
	code  string
}

func newFix(t *testing.T, opts ...func(*vaults.Config)) *fix {
	t.Helper()
	bio := biofake.New()
	enc := sealfake.New(bridge{a: bio})
	clock := newFakeClock(time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC))
	root := t.TempDir()
	cfg := vaults.Config{
		Root:     root,
		Sealer:   enc,
		Approver: bio,
		Clock:    clock,
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	m, err := vaults.Open(cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return &fix{t: t, root: root, m: m, bio: bio, enc: enc, clock: clock}
}

func (f *fix) script(results ...biometric.Result) {
	f.t.Helper()
	if err := f.bio.Script(results...); err != nil {
		f.t.Fatal(err)
	}
}

func okShow(code *string) func(string) error {
	return func(c string) error {
		*code = c
		return nil
	}
}

func okCheck(string) error { return nil }

func (f *fix) setup() string {
	f.t.Helper()
	_, ok, err := f.m.Installation()
	if err != nil {
		f.t.Fatalf("installation: %v", err)
	}
	if ok {
		return f.code
	}
	var code string
	f.script(biometric.Approved)
	if err := f.m.Setup(context.Background(), okShow(&code), okCheck); err != nil {
		f.t.Fatalf("setup: %v", err)
	}
	f.code = code
	return code
}

func (f *fix) create(name string, opt vaults.Options) vaults.Created {
	f.t.Helper()
	f.setup()
	f.script(biometric.Approved)
	created, err := f.m.Create(context.Background(), name, opt)
	if err != nil {
		f.t.Fatalf("create %s: %v", name, err)
	}
	return created
}

func (f *fix) unlock(name, reason string, d time.Duration) []byte {
	f.t.Helper()
	key, err := f.m.Unlock(context.Background(), name, reason, d)
	if err != nil {
		f.t.Fatalf("unlock %s: %v", name, err)
	}
	return key
}

// recover sets Touch ID up again with code; proving it takes one more
// approval.
func (f *fix) recover(code string) error {
	f.t.Helper()
	f.script(biometric.Approved)
	return f.m.Recover(context.Background(), code, vaults.MethodTouchID)
}

func take(t *testing.T, ch <-chan vaults.Event) vaults.Event {
	t.Helper()
	select {
	case e := <-ch:
		return e
	default:
		t.Fatal("no event waiting")
	}
	return vaults.Event{}
}

func noEvent(t *testing.T, ch <-chan vaults.Event) {
	t.Helper()
	select {
	case e := <-ch:
		t.Fatalf("unexpected event %+v", e)
	default:
	}
}

func kinds(t *testing.T, root, name string) []string {
	t.Helper()
	dir := filepath.Join(root, "audit", name)
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".jsonl") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	var out []string
	for _, file := range files {
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range bytes.Split(b, []byte("\n")) {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			var rec struct {
				Kind   string            `json:"kind"`
				Fields map[string]string `json:"fields"`
			}
			if err := json.Unmarshal(line, &rec); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			out = append(out, rec.Kind)
			for _, v := range rec.Fields {
				if strings.Contains(v, "CVK1") {
					t.Fatalf("audit field contains a seal: %s", rec.Kind)
				}
			}
		}
	}
	return out
}

// lastFields returns the fields of the last audit record of kind in the
// log name, or nil.
func lastFields(t *testing.T, root, name, kind string) map[string]string {
	t.Helper()
	dir := filepath.Join(root, "audit", name)
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".jsonl") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	var last map[string]string
	for _, file := range files {
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range bytes.Split(b, []byte("\n")) {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			var rec struct {
				Kind   string            `json:"kind"`
				Fields map[string]string `json:"fields"`
			}
			if err := json.Unmarshal(line, &rec); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			if rec.Kind == kind {
				last = rec.Fields
			}
		}
	}
	return last
}

func hasKind(kinds []string, want string) bool {
	for _, k := range kinds {
		if k == want {
			return true
		}
	}
	return false
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != want {
		t.Fatalf("%s mode %o, want %o", path, info.Mode().Perm(), want)
	}
}

func assertNoSecret(t *testing.T, root string, secrets ...string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if strings.HasPrefix(d.Name(), ".tmp-") {
			t.Errorf("temp file left behind: %s", path)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, s := range secrets {
			if s != "" && bytes.Contains(b, []byte(s)) {
				t.Errorf("%s contains secret material", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func flipJSONBytes(t *testing.T, path, field string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	// field is a dotted path: "diskKey", "rule.slots.0.options.0.sealed".
	parts := strings.Split(field, ".")
	var parent any = m
	for _, p := range parts[:len(parts)-1] {
		switch c := parent.(type) {
		case map[string]any:
			parent = c[p]
		case []any:
			i, err := strconv.Atoi(p)
			if err != nil || i >= len(c) {
				t.Fatalf("%s: bad index %s", field, p)
			}
			parent = c[i]
		default:
			t.Fatalf("%s: %s is %T", field, p, parent)
		}
	}
	obj, ok := parent.(map[string]any)
	if !ok {
		t.Fatalf("%s: parent is %T", field, parent)
	}
	last := parts[len(parts)-1]
	s, ok := obj[last].(string)
	if !ok {
		t.Fatalf("%s is %T", field, obj[last])
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		t.Fatal("empty field")
	}
	raw[len(raw)-1] ^= 0xff
	obj[last] = base64.StdEncoding.EncodeToString(raw)
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, '\n')
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCreateUnlockLock(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	created := f.create("prod", vaults.Options{})
	if !codePattern.MatchString(f.code) {
		t.Fatalf("recovery code %q", f.code)
	}
	if created.Name != "prod" {
		t.Fatalf("name %s", created.Name)
	}
	if created.RecoveryCode != "" {
		t.Fatal("create returned a recovery code")
	}
	reqs := f.bio.Requests()
	if len(reqs) != 2 || reqs[0].Reason != vaults.SetupFinishReason || reqs[1].Reason != "Create vault prod" {
		t.Fatalf("setup/create prompts %+v", reqs)
	}
	f.script(biometric.Approved, biometric.Approved)

	list, err := f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "prod" || list[0].State != vaults.StateLocked {
		t.Fatalf("list %+v", list)
	}
	if list[0].MemoryMB != vaults.DefaultMemoryMB || list[0].CPUs != vaults.DefaultCPUs || list[0].UnlockFor != vaults.DefaultUnlockFor {
		t.Fatalf("defaults %+v", list[0])
	}
	inst, ok, err := f.m.Installation()
	if err != nil || !ok || inst.Vaults != 1 {
		t.Fatalf("installation %+v ok %v err %v", inst, ok, err)
	}

	key := f.unlock("prod", "unlock prod for kubectl", 0)
	if len(key) != 32 {
		t.Fatalf("disk key length %d", len(key))
	}
	reqs = f.bio.Requests()
	if len(reqs) != 3 || reqs[2].Reason != "unlock prod for kubectl" || reqs[2].Vault != vaults.SealerLabel {
		t.Fatalf("prompt %+v", reqs)
	}
	ev := take(t, f.m.Events())
	if ev.Kind != vaults.EventUnlocked || ev.Name != "prod" || !ev.Until.Equal(f.clock.Now().Add(15*time.Minute)) {
		t.Fatalf("event %+v now %s", ev, f.clock.Now())
	}
	list, err = f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if list[0].State != vaults.StateOpen || !list[0].OpenUntil.Equal(ev.Until) {
		t.Fatalf("open list %+v", list[0])
	}

	if err := f.m.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	ev = take(t, f.m.Events())
	if ev.Kind != vaults.EventLocked || ev.Name != "prod" {
		t.Fatalf("lock event %+v", ev)
	}
	if err := f.m.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	noEvent(t, f.m.Events())
	list, err = f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if list[0].State != vaults.StateLocked || !list[0].OpenUntil.IsZero() {
		t.Fatalf("locked list %+v", list[0])
	}

	again := f.unlock("prod", "unlock prod again", 0)
	if !bytes.Equal(key, again) {
		t.Fatal("second unlock returned a different disk key")
	}

	assertMode(t, f.root, 0o700)
	assertMode(t, filepath.Join(f.root, "vaults"), 0o700)
	assertMode(t, filepath.Join(f.root, "vaults", "prod"), 0o700)
	assertMode(t, filepath.Join(f.root, "vaults", "prod", "vault.json"), 0o600)
	assertMode(t, filepath.Join(f.root, "identity.json"), 0o600)
	assertMode(t, filepath.Join(f.root, "audit", "prod"), 0o700)
	assertMode(t, filepath.Join(f.root, "audit", "_install"), 0o700)

	bare := strings.ReplaceAll(f.code, "-", "")
	assertNoSecret(t, f.root,
		f.code,
		bare,
		hex.EncodeToString(key),
		string(key),
	)
	got := kinds(t, f.root, "prod")
	if !hasKind(got, vaults.AuditCreated) || !hasKind(got, vaults.AuditUnlocked) || !hasKind(got, vaults.AuditLocked) {
		t.Fatalf("audit %v", got)
	}
	if !hasKind(kinds(t, f.root, "_install"), vaults.AuditRecoveryCreated) {
		t.Fatal("missing recovery.created")
	}
}

func TestTouchIDNotApproved(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		result biometric.Result
	}{
		{"cancelled", biometric.Cancelled},
		{"timed out", biometric.TimedOut},
		{"unavailable", biometric.Unavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFix(t)
			f.create("prod", vaults.Options{})
			f.script(tc.result)
			key, err := f.m.Unlock(context.Background(), "prod", "unlock prod", 0)
			if key != nil {
				t.Fatal("returned a key")
			}
			if !errors.Is(err, vaults.ErrNotApproved) {
				t.Fatalf("error %v", err)
			}
			list, err := f.m.List()
			if err != nil {
				t.Fatal(err)
			}
			if list[0].State != vaults.StateLocked {
				t.Fatalf("state %s", list[0].State)
			}
			noEvent(t, f.m.Events())
			if !hasKind(kinds(t, f.root, "prod"), vaults.AuditApprovalRefused) {
				t.Fatal("refusal was not audited")
			}
		})
	}
}

func TestUnlockContextCancel(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("prod", vaults.Options{})
	f.script(biometric.Approved)
	ctx, cancel := context.WithCancel(context.Background())
	if err := f.bio.SetOnPrompt(func(biometric.Request) { cancel() }); err != nil {
		t.Fatal(err)
	}
	_, err := f.m.Unlock(ctx, "prod", "unlock prod", 0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v", err)
	}
	list, err := f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if list[0].State != vaults.StateLocked {
		t.Fatalf("state %s", list[0].State)
	}
}

func TestExpiryAndReminder(t *testing.T) {
	t.Parallel()
	t.Run("reminder then lock", func(t *testing.T) {
		t.Parallel()
		f := newFix(t)
		f.create("prod", vaults.Options{UnlockFor: 15 * time.Minute})
		f.script(biometric.Approved)
		start := f.clock.Now()
		f.unlock("prod", "unlock prod", 0)
		ev := take(t, f.m.Events())
		if ev.Kind != vaults.EventUnlocked || !ev.Until.Equal(start.Add(15*time.Minute)) {
			t.Fatalf("unlocked %+v", ev)
		}
		f.clock.Advance(13 * time.Minute)
		ev = take(t, f.m.Events())
		if ev.Kind != vaults.EventReminder || !ev.Until.Equal(start.Add(15*time.Minute)) {
			t.Fatalf("reminder %+v", ev)
		}
		list, err := f.m.List()
		if err != nil {
			t.Fatal(err)
		}
		if list[0].State != vaults.StateOpen {
			t.Fatal("reminder locked the vault")
		}
		f.clock.Advance(2 * time.Minute)
		ev = take(t, f.m.Events())
		if ev.Kind != vaults.EventLocked {
			t.Fatalf("lock %+v", ev)
		}
		list, err = f.m.List()
		if err != nil {
			t.Fatal(err)
		}
		if list[0].State != vaults.StateLocked {
			t.Fatal("still open")
		}
		noEvent(t, f.m.Events())
		got := kinds(t, f.root, "prod")
		if !hasKind(got, vaults.AuditLocked) {
			t.Fatalf("audit %v", got)
		}
	})

	t.Run("short window skips reminder", func(t *testing.T) {
		t.Parallel()
		f := newFix(t)
		f.create("prod", vaults.Options{UnlockFor: time.Minute})
		f.script(biometric.Approved)
		f.unlock("prod", "unlock prod", 0)
		take(t, f.m.Events())
		f.clock.Advance(time.Minute)
		ev := take(t, f.m.Events())
		if ev.Kind != vaults.EventLocked {
			t.Fatalf("event %+v", ev)
		}
		noEvent(t, f.m.Events())
	})
}

func TestKeepOpen(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("prod", vaults.Options{})
	f.script(biometric.Approved, biometric.Cancelled, biometric.Approved)
	start := f.clock.Now()
	f.unlock("prod", "unlock prod", 0)
	take(t, f.m.Events())

	err := f.m.KeepOpen(context.Background(), "prod", 15*time.Minute)
	if !errors.Is(err, vaults.ErrNotApproved) {
		t.Fatalf("cancel error %v", err)
	}
	noEvent(t, f.m.Events())
	list, err := f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if !list[0].OpenUntil.Equal(start.Add(15 * time.Minute)) {
		t.Fatalf("until changed to %s", list[0].OpenUntil)
	}

	f.clock.Advance(10 * time.Minute)
	if err := f.m.KeepOpen(context.Background(), "prod", 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	ev := take(t, f.m.Events())
	wantUntil := f.clock.Now().Add(15 * time.Minute)
	if ev.Kind != vaults.EventUnlocked || !ev.Until.Equal(wantUntil) {
		t.Fatalf("keep event %+v want until %s", ev, wantUntil)
	}
	// The Touch ID sheet shows the action word for word. The action's
	// target vault is not part of the sheet (biometric.Request: every word
	// the person reads is in Reason); the approval records it in the audit,
	// with the methods that answered.
	reqs := f.bio.Requests()
	if len(reqs) != 5 || reqs[4].Reason != "Keep vault prod open for 15 minutes" {
		t.Fatalf("prompts %+v", reqs)
	}
	if got := lastFields(t, f.root, "_install", vaults.AuditApproved); got["vault"] != "prod" || got["methods"] != vaults.MethodTouchID {
		t.Fatalf("approval audit %v, want vault prod by touchid", got)
	}

	f.clock.Advance(5 * time.Minute) // old deadline
	noEvent(t, f.m.Events())
	list, err = f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if list[0].State != vaults.StateOpen {
		t.Fatal("old deadline locked the vault")
	}
	f.clock.Advance(8 * time.Minute) // two minutes before the new deadline
	ev = take(t, f.m.Events())
	if ev.Kind != vaults.EventReminder {
		t.Fatalf("reminder %+v", ev)
	}
	f.clock.Advance(2 * time.Minute)
	ev = take(t, f.m.Events())
	if ev.Kind != vaults.EventLocked {
		t.Fatalf("lock %+v", ev)
	}
	if err := f.m.KeepOpen(context.Background(), "prod", 15*time.Minute); !errors.Is(err, vaults.ErrLocked) {
		t.Fatalf("locked keep-open error %v", err)
	}
}

// An unlock lasts exactly as long as was asked for, also when that is not
// one of the offered windows, and never longer than the vault's own then.
func TestUnlockForWholeMinutes(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("prod", vaults.Options{}) // 15 minutes
	f.script(biometric.Approved)
	asked := len(f.bio.Requests())
	for _, d := range []time.Duration{16 * time.Minute, 90 * time.Second, time.Second, -6 * time.Minute} {
		if _, err := f.m.Unlock(context.Background(), "prod", "unlock prod", d); !errors.Is(err, vaults.ErrWindow) {
			t.Fatalf("%s: %v", d, err)
		}
	}
	if len(f.bio.Requests()) != asked {
		t.Fatal("a refused length asked for approval")
	}
	f.unlock("prod", "unlock prod", 6*time.Minute)
	list, err := f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if want := f.clock.Now().Add(6 * time.Minute); !list[0].OpenUntil.Equal(want) {
		t.Fatalf("open until %s, want %s", list[0].OpenUntil, want)
	}
}

// Extend always asks, counts from the approval, stays within the vault's
// own window and never shortens the time left.
func TestExtend(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("prod", vaults.Options{})
	f.script(biometric.Approved, biometric.Cancelled, biometric.Approved, biometric.Approved, biometric.Approved)
	const why = "keep vault “prod” open for 6 minutes from now because Claude asked: “push”"
	ctx := context.Background()
	if err := f.m.Extend(ctx, "prod", why, 6*time.Minute); !errors.Is(err, vaults.ErrLocked) {
		t.Fatalf("locked: %v", err)
	}
	start := f.clock.Now()
	f.unlock("prod", "unlock prod", 0) // 15 minutes
	take(t, f.m.Events())
	until := func() time.Time {
		t.Helper()
		list, err := f.m.List()
		if err != nil {
			t.Fatal(err)
		}
		return list[0].OpenUntil
	}

	asked := len(f.bio.Requests())
	for _, d := range []time.Duration{20 * time.Minute, 90 * time.Second, time.Second, -time.Minute} {
		if err := f.m.Extend(ctx, "prod", why, d); err == nil {
			t.Fatalf("%s accepted", d)
		}
	}
	if len(f.bio.Requests()) != asked {
		t.Fatal("a refused length asked for approval")
	}

	f.clock.Advance(12 * time.Minute)
	take(t, f.m.Events()) // the reminder
	if err := f.m.Extend(ctx, "prod", why, 6*time.Minute); !errors.Is(err, vaults.ErrNotApproved) {
		t.Fatalf("declined: %v", err)
	}
	if !until().Equal(start.Add(15 * time.Minute)) {
		t.Fatalf("declined, but until is %s", until())
	}

	if err := f.m.Extend(ctx, "prod", why, 6*time.Minute); err != nil {
		t.Fatal(err)
	}
	want := f.clock.Now().Add(6 * time.Minute)
	if ev := take(t, f.m.Events()); ev.Kind != vaults.EventUnlocked || !ev.Until.Equal(want) || !until().Equal(want) {
		t.Fatalf("event %+v until %s, want %s", ev, until(), want)
	}
	reqs := f.bio.Requests()
	if len(reqs) != asked+2 || reqs[len(reqs)-1].Reason != why {
		t.Fatalf("prompts %+v", reqs)
	}
	if got := lastFields(t, f.root, "prod", vaults.AuditKeptOpen); got["for"] != "6m0s" || got["reason"] != why {
		t.Fatalf("audit %v", got)
	}

	if err := f.m.Extend(ctx, "prod", why, 2*time.Minute); err != nil || !until().Equal(want) {
		t.Fatalf("shorter: %v, until %s want %s", err, until(), want)
	}

	// Approved, but the app was unpaired while the prompt was up.
	gone := errors.New("unpaired")
	if err := f.m.Extend(statemac.WithGate(ctx, func() error { return gone }), "prod", why, 10*time.Minute); !errors.Is(err, gone) || !until().Equal(want) {
		t.Fatalf("gate: %v, until %s", err, until())
	}
}

func TestDestroy(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("prod", vaults.Options{})
	f.script(biometric.Approved, biometric.Cancelled, biometric.Approved)
	f.unlock("prod", "unlock prod", 0)
	take(t, f.m.Events())

	err := f.m.Destroy(context.Background(), "prod", "Destroy vault prod")
	if !errors.Is(err, vaults.ErrNotApproved) {
		t.Fatalf("cancel error %v", err)
	}
	list, err := f.m.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("list %+v err %v", list, err)
	}

	if err := f.m.Destroy(context.Background(), "prod", "Destroy vault prod"); err != nil {
		t.Fatal(err)
	}
	ev := take(t, f.m.Events())
	if ev.Kind != vaults.EventDestroyed || ev.Name != "prod" {
		t.Fatalf("event %+v", ev)
	}
	noEvent(t, f.m.Events())
	list, err = f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("list %+v", list)
	}
	if _, err := os.Stat(filepath.Join(f.root, "vaults", "prod")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("vault dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.root, "identity.json")); err != nil {
		t.Fatal("identity was removed with one vault")
	}
	reqs := f.bio.Requests()
	if reqs[len(reqs)-1].Reason != "Destroy vault prod" {
		t.Fatalf("destroy prompt %+v", reqs[len(reqs)-1])
	}
	if got := lastFields(t, f.root, "_install", vaults.AuditApproved); got["vault"] != "prod" || got["methods"] != vaults.MethodTouchID {
		t.Fatalf("approval audit %v, want vault prod by touchid", got)
	}
}

func TestDestroyAll(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	firstCode := f.setup()
	f.create("prod", vaults.Options{})
	f.create("git", vaults.Options{})
	f.script(biometric.Cancelled, biometric.Approved)
	idBytes, err := os.ReadFile(filepath.Join(f.root, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var id struct {
		Sealer sealer.KeyRef `json:"sealer"`
		Master []byte        `json:"master"`
	}
	if err := json.Unmarshal(idBytes, &id); err != nil {
		t.Fatal(err)
	}

	err = f.m.DestroyAll(context.Background(), "Destroy all vaults")
	if !errors.Is(err, vaults.ErrNotApproved) {
		t.Fatalf("cancel error %v", err)
	}
	list, err := f.m.List()
	if err != nil || len(list) != 2 {
		t.Fatalf("list after cancel %+v %v", list, err)
	}

	if err := f.m.DestroyAll(context.Background(), "Destroy all vaults"); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		ev := take(t, f.m.Events())
		if ev.Kind != vaults.EventDestroyed {
			t.Fatalf("event %+v", ev)
		}
		seen[ev.Name] = true
	}
	if !seen["prod"] || !seen["git"] {
		t.Fatalf("destroyed %v", seen)
	}
	list, err = f.m.List()
	if err != nil || len(list) != 0 {
		t.Fatalf("list %+v %v", list, err)
	}
	if _, err := os.Stat(filepath.Join(f.root, "identity.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("identity: %v", err)
	}
	_, err = f.enc.Unwrap(context.Background(), id.Sealer, id.Master, "after destroy all")
	if !errors.Is(err, sealer.ErrUnknownKey) {
		t.Fatalf("old key: %v", err)
	}
	_, ok, err := f.m.Installation()
	if err != nil || ok {
		t.Fatalf("installation ok %v err %v", ok, err)
	}
	if err := f.m.Recover(context.Background(), firstCode, vaults.MethodTouchID); !errors.Is(err, vaults.ErrNoInstallation) {
		t.Fatalf("recover after destroy all: %v", err)
	}

	f.code = ""
	secondCode := f.setup()
	f.create("prod", vaults.Options{})
	if secondCode == "" || secondCode == firstCode {
		t.Fatal("fresh installation did not issue a new recovery code")
	}
	f.enc.SimulateEnrollmentChange()
	if err := f.m.Recover(context.Background(), firstCode, vaults.MethodTouchID); !errors.Is(err, vaults.ErrWrongCode) {
		t.Fatalf("old code: %v", err)
	}
	if err := f.recover(secondCode); err != nil {
		t.Fatalf("new code: %v", err)
	}
}

func TestRecoverAfterEnrollmentChange(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	code := f.setup()
	f.create("prod", vaults.Options{})
	f.create("git", vaults.Options{})
	f.script(biometric.Approved, biometric.Approved, biometric.Approved, biometric.Approved)
	prodKey := f.unlock("prod", "unlock prod", 0)
	gitKey := f.unlock("git", "unlock git", 0)
	if bytes.Equal(prodKey, gitKey) {
		t.Fatal("vaults share a disk key")
	}
	if err := f.m.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	if err := f.m.Lock("git"); err != nil {
		t.Fatal(err)
	}
	take(t, f.m.Events())
	take(t, f.m.Events())
	take(t, f.m.Events())
	take(t, f.m.Events())

	queued := f.bio.Queued()
	f.enc.SimulateEnrollmentChange()
	_, err := f.m.Unlock(context.Background(), "prod", "unlock prod", 0)
	if !errors.Is(err, sealer.ErrKeyInvalidated) {
		t.Fatalf("unlock after enrollment change: %v", err)
	}
	if f.bio.Queued() != queued {
		t.Fatal("invalidated key prompted")
	}
	shown := len(f.bio.Requests())
	typed := strings.ToLower(strings.ReplaceAll(code, "-", " "))
	if err := f.recover(typed); err != nil {
		t.Fatal(err)
	}
	if len(f.bio.Requests()) != shown+1 {
		t.Fatal("recover did not prove the new key with one prompt")
	}
	list, err := f.m.List()
	if err != nil || len(list) != 2 {
		t.Fatalf("list %+v %v", list, err)
	}
	for _, v := range list {
		if v.State != vaults.StateLocked {
			t.Fatalf("%s is %s", v.Name, v.State)
		}
	}
	if !bytes.Equal(prodKey, f.unlock("prod", "unlock prod", 0)) {
		t.Fatal("prod disk key changed")
	}
	if !bytes.Equal(gitKey, f.unlock("git", "unlock git", 0)) {
		t.Fatal("git disk key changed")
	}
	if !hasKind(kinds(t, f.root, "_install"), vaults.AuditRecoveryUsed) {
		t.Fatal("recovery was not audited")
	}
}

func TestWrongRecoveryCode(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	code := f.setup()
	f.create("prod", vaults.Options{})
	otherFix := newFix(t)
	other := otherFix.setup()
	otherFix.create("prod", vaults.Options{})
	f.enc.SimulateEnrollmentChange()

	before, err := os.ReadFile(filepath.Join(f.root, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		code string
		err  error
	}{
		{"empty", "", vaults.ErrMalformedCode},
		{"typo", code[:len(code)-1] + "U", vaults.ErrMalformedCode},
		{"other installation", other, vaults.ErrWrongCode},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := f.m.Recover(context.Background(), tc.code, vaults.MethodTouchID)
			if !errors.Is(err, tc.err) {
				t.Fatalf("error %v", err)
			}
		})
	}
	after, err := os.ReadFile(filepath.Join(f.root, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("a rejected code changed identity.json")
	}
	if err := f.recover(code); err != nil {
		t.Fatal(err)
	}
}

func TestNewRecoveryCode(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	code1 := f.setup()
	f.create("prod", vaults.Options{})
	f.script(biometric.Approved, biometric.Cancelled, biometric.Approved, biometric.Approved)
	key := f.unlock("prod", "unlock prod", 0)
	if err := f.m.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	take(t, f.m.Events())
	take(t, f.m.Events())

	inst, _, err := f.m.Installation()
	if err != nil {
		t.Fatal(err)
	}
	err = f.m.NewRecoveryCode(context.Background(), "Make a new recovery code", okShow(new(string)), okCheck)
	if !errors.Is(err, vaults.ErrNotApproved) {
		t.Fatalf("cancel error %v", err)
	}
	f.enc.SimulateEnrollmentChange()
	if err := f.recover(code1); err != nil {
		t.Fatalf("code still works after a cancelled rotation: %v", err)
	}

	f.clock.Advance(time.Minute)
	var code2 string
	err = f.m.NewRecoveryCode(context.Background(), "Make a new recovery code", okShow(&code2), okCheck)
	if err != nil {
		t.Fatal(err)
	}
	if code2 == "" || code2 == code1 || !codePattern.MatchString(code2) {
		t.Fatalf("new code %q", code2)
	}
	inst2, _, err := f.m.Installation()
	if err != nil {
		t.Fatal(err)
	}
	if !inst2.RecoveryCreated.After(inst.RecoveryCreated) {
		t.Fatalf("recovery time %s then %s", inst.RecoveryCreated, inst2.RecoveryCreated)
	}
	assertNoSecret(t, f.root, code1, code2, strings.ReplaceAll(code2, "-", ""))

	f.enc.SimulateEnrollmentChange()
	if err := f.m.Recover(context.Background(), code1, vaults.MethodTouchID); !errors.Is(err, vaults.ErrWrongCode) {
		t.Fatalf("retired code: %v", err)
	}
	if err := f.recover(code2); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, f.unlock("prod", "unlock prod", 0)) {
		t.Fatal("disk key changed across recovery-code rotation")
	}
}

func TestLogConcurrent(t *testing.T) {
	t.Parallel()
	const n = 8
	f := newFix(t)
	f.create("prod", vaults.Options{})
	f.script(biometric.Approved)

	var wg sync.WaitGroup
	errs := make([]error, n+2)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := "v" + string(rune('0'+i))
			if _, err := f.m.Log(name); err != nil {
				errs[i] = err
				return
			}
			_, errs[i] = f.m.Log("prod")
		}(i)
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, errs[n] = f.m.Unlock(context.Background(), "prod", "unlock prod", 0)
	}()
	go func() {
		defer wg.Done()
		for j := 0; j < 32; j++ {
			if _, err := f.m.Log("prod"); err != nil {
				errs[n+1] = err
				return
			}
		}
		errs[n+1] = f.m.Lock("prod")
	}()
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent log/unlock/lock %d: %v", i, err)
		}
	}
	if _, err := f.m.Log("prod"); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentUnlocks(t *testing.T) {
	t.Parallel()
	const n = 8
	f := newFix(t)
	f.create("prod", vaults.Options{})
	for i := 0; i < n; i++ {
		f.script(biometric.Approved)
	}
	var wg sync.WaitGroup
	keys := make([][]byte, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			keys[i], errs[i] = f.m.Unlock(context.Background(), "prod", "unlock prod", 0)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("unlock %d: %v", i, err)
		}
		if !bytes.Equal(keys[0], keys[i]) {
			t.Fatalf("key %d differs", i)
		}
	}
	if len(keys[0]) != 32 {
		t.Fatalf("key length %d", len(keys[0]))
	}
	list, err := f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if list[0].State != vaults.StateOpen {
		t.Fatal("not open")
	}
}

func TestTamperedWrappedKey(t *testing.T) {
	t.Parallel()
	t.Run("disk key", func(t *testing.T) {
		t.Parallel()
		f := newFix(t)
		f.create("prod", vaults.Options{})
		f.script(biometric.Approved)
		flipJSONBytes(t, filepath.Join(f.root, "vaults", "prod", "vault.json"), "diskKey")
		_, err := f.m.Unlock(context.Background(), "prod", "unlock prod", 0)
		if !errors.Is(err, vaults.ErrSealed) {
			t.Fatalf("error %v", err)
		}
		list, err := f.m.List()
		if err != nil {
			t.Fatal(err)
		}
		if list[0].State != vaults.StateLocked {
			t.Fatal("tampered key opened the window")
		}
	})
	// The master key is split by the installation's unlock rule in
	// identity.json; the check binds the rebuilt key.
	for _, field := range []string{"rule.slots.0.options.0.sealed", "check"} {
		t.Run("master key "+field, func(t *testing.T) {
			t.Parallel()
			f := newFix(t)
			f.create("prod", vaults.Options{})
			f.script(biometric.Approved)
			flipJSONBytes(t, filepath.Join(f.root, "identity.json"), field)
			_, err := f.m.Unlock(context.Background(), "prod", "unlock prod", 0)
			if err == nil || errors.Is(err, vaults.ErrNotApproved) {
				t.Fatalf("error %v", err)
			}
			list, err := f.m.List()
			if err != nil {
				t.Fatal(err)
			}
			if list[0].State != vaults.StateLocked {
				t.Fatal("tampered master key opened the window")
			}
		})
	}
}

func TestNames(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	bad := []string{"", "A", "Prod", "has space", "prod_1", strings.Repeat("a", 33), "dot.name", "../x"}
	for _, name := range bad {
		_, err := f.m.Create(context.Background(), name, vaults.Options{})
		if !errors.Is(err, vaults.ErrBadName) {
			t.Fatalf("name %q error %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(f.root, "identity.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a rejected name created the installation")
	}
	long := strings.Repeat("a", 32)
	if created := f.create(long, vaults.Options{}); created.Name != long {
		t.Fatal("32-character name was not created")
	}
	if _, ok, err := f.m.Installation(); err != nil || !ok {
		t.Fatal("setup did not write the installation")
	}
	f.create("-ok", vaults.Options{})
	f.script(biometric.Approved)
	_, err := f.m.Create(context.Background(), long, vaults.Options{})
	if !errors.Is(err, vaults.ErrExists) {
		t.Fatalf("duplicate error %v", err)
	}
	if f.bio.Queued() != 1 {
		t.Fatalf("duplicate create consumed an approval, %d left", f.bio.Queued())
	}
	list, err := f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Name != "-ok" || list[1].Name != long {
		t.Fatalf("list %+v", list)
	}
}

func TestWindows(t *testing.T) {
	t.Parallel()
	t.Run("allowed and rejected", func(t *testing.T) {
		f := newFix(t, func(c *vaults.Config) { c.MaxUnlock = time.Hour })
		rejected := []vaults.Options{
			{UnlockFor: 2 * time.Hour},
			{UnlockFor: 8 * time.Hour},
			{UnlockFor: 6 * time.Minute},
			{UnlockFor: 24 * time.Hour},
			{MemoryMB: 511},
			{MemoryMB: 32769},
			{CPUs: 17},
		}
		for _, opt := range rejected {
			_, err := f.m.Create(context.Background(), "prod", opt)
			if err == nil {
				t.Fatalf("accepted %+v", opt)
			}
			if opt.UnlockFor > time.Hour && opt.MemoryMB == 0 && opt.CPUs == 0 {
				if !errors.Is(err, vaults.ErrAboveMax) && !errors.Is(err, vaults.ErrWindow) {
					t.Fatalf("%+v error %v", opt, err)
				}
			}
		}
		if _, err := os.Stat(filepath.Join(f.root, "identity.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("rejected options created the installation")
		}
		f.create("prod", vaults.Options{UnlockFor: 15 * time.Minute, MemoryMB: 1024, CPUs: 1})
		f.script(biometric.Approved)
		_, err := f.m.Unlock(context.Background(), "prod", "unlock prod", 2*time.Hour)
		if !errors.Is(err, vaults.ErrAboveMax) {
			t.Fatalf("explicit over-max error %v", err)
		}
		if f.bio.Queued() != 1 {
			t.Fatal("rejected window consumed the approval")
		}
		key := f.unlock("prod", "unlock prod", 0)
		if len(key) != 32 {
			t.Fatal("capped unlock failed")
		}
		list, err := f.m.List()
		if err != nil {
			t.Fatal(err)
		}
		if !list[0].OpenUntil.Equal(f.clock.Now().Add(15 * time.Minute)) {
			t.Fatalf("until %s", list[0].OpenUntil)
		}
	})

	t.Run("lowered cap shortens the stored window", func(t *testing.T) {
		f := newFix(t)
		f.create("prod", vaults.Options{UnlockFor: 2 * time.Hour})
		cfg := vaults.Config{
			Root:      f.root,
			Sealer:    f.enc,
			Approver:  f.bio,
			Clock:     f.clock,
			MaxUnlock: time.Hour,
		}
		m, err := vaults.Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		f.script(biometric.Approved)
		if _, err := m.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
			t.Fatal(err)
		}
		ev := take(t, m.Events())
		if ev.Kind != vaults.EventUnlocked || !ev.Until.Equal(f.clock.Now().Add(time.Hour)) {
			t.Fatalf("capped event %+v now %s", ev, f.clock.Now())
		}
		f.clock.Advance(time.Hour - 2*time.Minute)
		ev = take(t, m.Events())
		if ev.Kind != vaults.EventReminder {
			t.Fatalf("reminder %+v", ev)
		}
		f.clock.Advance(2 * time.Minute)
		ev = take(t, m.Events())
		if ev.Kind != vaults.EventLocked {
			t.Fatalf("lock %+v", ev)
		}
	})
}

func TestRestartLocks(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("prod", vaults.Options{})
	f.script(biometric.Approved, biometric.Approved)
	key := f.unlock("prod", "unlock prod", 0)
	m, err := vaults.Open(vaults.Config{
		Root:     f.root,
		Sealer:   f.enc,
		Approver: f.bio,
		Clock:    f.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	list, err := m.List()
	if err != nil {
		t.Fatal(err)
	}
	if list[0].State != vaults.StateLocked {
		t.Fatal("restart kept the window")
	}
	if !bytes.Equal(key, f.unlockOn(m, "prod")) {
		t.Fatal("disk key changed across restart")
	}
}

// A second vault, created and unlocked after the first, opens with the
// same disk key after a restart as before it: the key is sealed under the
// master key at create, not tied to the process that made it.
func TestRestartKeepsEachVaultsDiskKey(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("first", vaults.Options{})
	f.script(biometric.Approved)
	first := f.unlock("first", "unlock first", 0)
	f.create("second", vaults.Options{})
	f.script(biometric.Approved)
	second := f.unlock("second", "unlock second", 0)
	if bytes.Equal(first, second) {
		t.Fatal("two vaults share a disk key")
	}
	m, err := vaults.Open(vaults.Config{Root: f.root, Sealer: f.enc, Approver: f.bio, Clock: f.clock})
	if err != nil {
		t.Fatal(err)
	}
	f.script(biometric.Approved, biometric.Approved)
	if !bytes.Equal(second, f.unlockOn(m, "second")) {
		t.Fatal("second vault's disk key changed across restart")
	}
	if !bytes.Equal(first, f.unlockOn(m, "first")) {
		t.Fatal("first vault's disk key changed across restart")
	}
}

func (f *fix) unlockOn(m *vaults.Manager, name string) []byte {
	f.t.Helper()
	key, err := m.Unlock(context.Background(), name, "unlock "+name, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	return key
}

func TestReasonRejected(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("prod", vaults.Options{})
	f.script(biometric.Approved)
	_, err := f.m.Unlock(context.Background(), "prod", "", 0)
	if !errors.Is(err, biometric.ErrReasonEmpty) {
		t.Fatalf("error %v", err)
	}
	if f.bio.Queued() != 1 {
		t.Fatal("invalid reason consumed the approval")
	}
	if len(f.unlock("prod", "unlock prod", 0)) != 32 {
		t.Fatal("retry failed")
	}
}

func TestOpenRejects(t *testing.T) {
	t.Parallel()
	bio := biofake.New()
	enc := sealfake.New(bridge{a: bio})
	clock := newFakeClock(time.Unix(0, 0).UTC())
	root := t.TempDir()
	cases := []struct {
		name string
		cfg  vaults.Config
	}{
		{"relative root", vaults.Config{Root: "vaults", Sealer: enc, Approver: bio}},
		{"nil sealer", vaults.Config{Root: root, Approver: bio}},
		{"nil approver", vaults.Config{Root: root, Sealer: enc}},
		{"bad max", vaults.Config{Root: root, Sealer: enc, Approver: bio, MaxUnlock: 30 * time.Minute}},
		{"negative lead", vaults.Config{Root: root, Sealer: enc, Approver: bio, ReminderLead: -time.Second}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := vaults.Open(tc.cfg); err == nil {
				t.Fatal("opened")
			}
		})
	}
	file := filepath.Join(root, "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vaults.Open(vaults.Config{Root: file, Sealer: enc, Approver: bio, Clock: clock}); err == nil {
		t.Fatal("opened a file")
	}
}

func TestNewRecoveryCodeCancelSheetKeepsOld(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	code1 := f.setup()
	f.create("prod", vaults.Options{})

	f.script(biometric.Approved)
	err := f.m.NewRecoveryCode(context.Background(), "Make a new recovery code", func(string) error {
		return errors.New("cancelled")
	}, okCheck)
	if err == nil {
		t.Fatal("cancelled show committed a new code")
	}

	f.enc.SimulateEnrollmentChange()
	if err := f.recover(code1); err != nil {
		t.Fatalf("old code after cancelled show: %v", err)
	}
}

func TestNewRecoveryCodeCheckCancelKeepsOld(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	code1 := f.setup()
	f.create("prod", vaults.Options{})

	f.script(biometric.Approved)
	var shown string
	err := f.m.NewRecoveryCode(context.Background(), "Make a new recovery code", okShow(&shown), func(string) error {
		return errors.New("cancelled")
	})
	if err == nil {
		t.Fatal("cancelled check committed a new code")
	}
	if shown == "" || shown == code1 {
		t.Fatalf("shown %q", shown)
	}

	f.enc.SimulateEnrollmentChange()
	if err := f.m.Recover(context.Background(), shown, vaults.MethodTouchID); !errors.Is(err, vaults.ErrWrongCode) {
		t.Fatalf("uncommitted code recovered: %v", err)
	}
	if err := f.recover(code1); err != nil {
		t.Fatalf("old code after cancelled check: %v", err)
	}
}

func TestConfigureMemoryAndWindow(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("prod", vaults.Options{MemoryMB: 2048, CPUs: 2, UnlockFor: 15 * time.Minute})

	mem := 4096
	cpus := 4
	if err := f.m.Configure(context.Background(), "prod", vaults.ConfigureOpts{MemoryMB: &mem, CPUs: &cpus}); err != nil {
		t.Fatal(err)
	}
	list, err := f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].MemoryMB != 4096 || list[0].CPUs != 4 || list[0].UnlockFor != 15*time.Minute {
		t.Fatalf("after resources %+v", list)
	}

	window := time.Hour
	f.script(biometric.Cancelled)
	if err := f.m.Configure(context.Background(), "prod", vaults.ConfigureOpts{UnlockFor: &window}); !errors.Is(err, vaults.ErrNotApproved) {
		t.Fatalf("cancel window: %v", err)
	}
	list, err = f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if list[0].UnlockFor != 15*time.Minute {
		t.Fatalf("window changed after cancel: %s", list[0].UnlockFor)
	}

	f.script(biometric.Approved)
	if err := f.m.Configure(context.Background(), "prod", vaults.ConfigureOpts{UnlockFor: &window}); err != nil {
		t.Fatal(err)
	}
	list, err = f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if list[0].UnlockFor != time.Hour {
		t.Fatalf("window %s", list[0].UnlockFor)
	}
}

// A shorter unlock window brings an open vault's end in: 12 minutes left
// with the window changed to 5 leaves 5. A longer one never extends it.
func TestConfigureShorterWindowShortensOpenVault(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("prod", vaults.Options{UnlockFor: 15 * time.Minute})
	if err := f.m.SetReminderLead(0); err != nil {
		t.Fatal(err)
	}
	f.script(biometric.Approved)
	_ = f.unlock("prod", "unlock prod", 0)
	take(t, f.m.Events())
	f.clock.Advance(3 * time.Minute) // 12 minutes left

	five := 5 * time.Minute
	f.script(biometric.Approved)
	if err := f.m.Configure(context.Background(), "prod", vaults.ConfigureOpts{UnlockFor: &five}); err != nil {
		t.Fatal(err)
	}
	ev := take(t, f.m.Events())
	if ev.Kind != vaults.EventUnlocked || !ev.Until.Equal(f.clock.Now().Add(five)) {
		t.Fatalf("event %+v, want unlocked until now+5m", ev)
	}
	if !hasKind(auditKinds(t, f.root, "prod"), vaults.AuditWindowShortened) {
		t.Fatal("no vault.window-shortened in the audit")
	}
	f.clock.Advance(5*time.Minute - time.Second)
	noEvent(t, f.m.Events())
	f.clock.Advance(time.Second)
	if ev := take(t, f.m.Events()); ev.Kind != vaults.EventLocked {
		t.Fatalf("event %+v, want locked at the new end", ev)
	}

	// Open again with 5 minutes; a longer window leaves the end alone.
	f.script(biometric.Approved)
	_ = f.unlock("prod", "unlock prod", 0)
	take(t, f.m.Events())
	hour := time.Hour
	f.script(biometric.Approved)
	if err := f.m.Configure(context.Background(), "prod", vaults.ConfigureOpts{UnlockFor: &hour}); err != nil {
		t.Fatal(err)
	}
	noEvent(t, f.m.Events())
	f.clock.Advance(5 * time.Minute)
	if ev := take(t, f.m.Events()); ev.Kind != vaults.EventLocked {
		t.Fatalf("event %+v, want locked at the old end", ev)
	}
}

func TestSetMaxUnlockAndReminderLead(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("prod", vaults.Options{UnlockFor: 15 * time.Minute})
	if err := f.m.SetMaxUnlock(time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := f.m.SetReminderLead(0); err != nil {
		t.Fatal(err)
	}
	f.script(biometric.Approved)
	_ = f.unlock("prod", "unlock prod", 0)
	take(t, f.m.Events())
	f.clock.Advance(13 * time.Minute)
	noEvent(t, f.m.Events())
}

// Keep open with no duration restarts the vault's own window, never a
// longer one: a 1-minute vault gets 1 more minute.
func TestKeepOpenUsesVaultWindow(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("prod", vaults.Options{UnlockFor: time.Minute})
	f.script(biometric.Approved, biometric.Approved)
	f.unlock("prod", "unlock prod", 0)
	take(t, f.m.Events())
	f.clock.Advance(30 * time.Second)
	// 30 seconds left of a 1-minute window: the reminder fires (20% of the
	// window or 30 seconds, whichever is longer).
	if ev := take(t, f.m.Events()); ev.Kind != vaults.EventReminder {
		t.Fatalf("want a reminder at 30 seconds left, got %+v", ev)
	}
	if err := f.m.KeepOpen(context.Background(), "prod", 0); err != nil {
		t.Fatal(err)
	}
	ev := take(t, f.m.Events())
	if want := f.clock.Now().Add(time.Minute); ev.Kind != vaults.EventUnlocked || !ev.Until.Equal(want) {
		t.Fatalf("keep event %+v want until %s", ev, want)
	}
	reqs := f.bio.Requests()
	if last := reqs[len(reqs)-1].Reason; last != "Keep vault prod open for 1 minute" {
		t.Fatalf("prompt %q", last)
	}
}

// A vault's display name can be set and changed; its key never changes,
// and changing the name asks no Touch ID.
func TestVaultLabel(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("prod", vaults.Options{Label: "Production (EU)"})
	list, err := f.m.List()
	if err != nil || len(list) != 1 || list[0].Name != "prod" || list[0].Label != "Production (EU)" {
		t.Fatalf("list %+v %v", list, err)
	}
	asked := len(f.bio.Requests())
	work := "Work vault"
	if err := f.m.Configure(context.Background(), "prod", vaults.ConfigureOpts{Label: &work}); err != nil {
		t.Fatal(err)
	}
	if len(f.bio.Requests()) != asked {
		t.Fatal("renaming the display name asked for Touch ID")
	}
	list, _ = f.m.List()
	if list[0].Name != "prod" || list[0].Label != "Work vault" {
		t.Fatalf("after rename %+v", list[0])
	}
	empty := ""
	if err := f.m.Configure(context.Background(), "prod", vaults.ConfigureOpts{Label: &empty}); err != nil {
		t.Fatal(err)
	}
	list, _ = f.m.List()
	if list[0].Label != "" {
		t.Fatalf("cleared label %+v", list[0])
	}
	for _, bad := range []string{" lead", "trail ", "tab\there", strings.Repeat("x", vaults.MaxLabel+1)} {
		b := bad
		if err := f.m.Configure(context.Background(), "prod", vaults.ConfigureOpts{Label: &b}); !errors.Is(err, vaults.ErrOptions) {
			t.Fatalf("label %q: %v", bad, err)
		}
	}
	if _, err := f.m.Create(context.Background(), "other", vaults.Options{Label: "\x07bell"}); !errors.Is(err, vaults.ErrOptions) {
		t.Fatalf("create with a bad label: %v", err)
	}
}

// Shells are off by default. Turning them on asks Touch ID and is audited;
// a cancel leaves them off; turning them off does not ask.
func TestSetShells(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.create("prod", vaults.Options{})
	ctx := context.Background()
	if on, err := f.m.ShellsAllowed("prod"); err != nil || on {
		t.Fatalf("default %v %v", on, err)
	}
	before := len(f.bio.Requests())
	f.script(biometric.Cancelled)
	if err := f.m.SetShells(ctx, "prod", true); !errors.Is(err, vaults.ErrNotApproved) {
		t.Fatalf("cancelled enable: %v", err)
	}
	if on, _ := f.m.ShellsAllowed("prod"); on {
		t.Fatal("a cancelled prompt turned shells on")
	}
	f.script(biometric.Approved)
	if err := f.m.SetShells(ctx, "prod", true); err != nil {
		t.Fatal(err)
	}
	reqs := f.bio.Requests()
	if len(reqs) != before+2 || !strings.Contains(reqs[len(reqs)-1].Reason, "Allow shells in vault prod") {
		t.Fatalf("prompts %+v", reqs[before:])
	}
	list, err := f.m.List()
	if err != nil || !list[0].Shells {
		t.Fatalf("list %+v %v", list, err)
	}
	if err := f.m.SetShells(ctx, "prod", true); err != nil || len(f.bio.Requests()) != before+2 {
		t.Fatalf("repeat enable prompted or failed: %v", err)
	}
	if err := f.m.SetShells(ctx, "prod", false); err != nil || len(f.bio.Requests()) != before+2 {
		t.Fatalf("disable prompted or failed: %v", err)
	}
	if on, _ := f.m.ShellsAllowed("prod"); on {
		t.Fatal("still on after disable")
	}
}
