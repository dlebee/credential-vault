package prompt

import (
	"bytes"
	"context"
	"errors"
	"testing"

	port "github.com/dlebee/credential-vault/core/ports/prompt"
)

type fakeUI struct {
	secret     []byte
	secretErr  error
	shown      [][]byte
	showErr    error
	recovery   []byte
	recoverErr error
	checkA     []byte
	checkB     []byte
	checkErr   error
	lastA      int
	lastB      int
	lastReq    port.Request
	pairName   string
	pairCode   []byte
	pairErr    error
	review     port.HostReview
	reviewErr  error
	pin        []byte
	pinErr     error
	lastPIN    port.PINRequest
	confirmErr error
	lastConf   port.ConfirmRequest
	picked     int
	pickErr    error
}

func (f *fakeUI) pick(context.Context, port.PickRequest) (int, error) { return f.picked, f.pickErr }

func (f *fakeUI) reviewHosts(ctx context.Context, r port.HostReview) error {
	f.review = r
	return f.reviewErr
}

func (f *fakeUI) askSecret(ctx context.Context, req port.Request) ([]byte, error) {
	f.lastReq = req
	if f.secretErr != nil {
		return nil, f.secretErr
	}
	return append([]byte(nil), f.secret...), nil
}

func (f *fakeUI) showRecovery(ctx context.Context, code []byte) error {
	f.shown = append(f.shown, append([]byte(nil), code...))
	return f.showErr
}

func (f *fakeUI) askRecovery(ctx context.Context) ([]byte, error) {
	if f.recoverErr != nil {
		return nil, f.recoverErr
	}
	return append([]byte(nil), f.recovery...), nil
}

func (f *fakeUI) checkRecovery(ctx context.Context, groupA, groupB int) ([]byte, []byte, error) {
	f.lastA, f.lastB = groupA, groupB
	if f.checkErr != nil {
		return nil, nil, f.checkErr
	}
	return append([]byte(nil), f.checkA...), append([]byte(nil), f.checkB...), nil
}

func (f *fakeUI) showPairing(ctx context.Context, name string, code []byte) error {
	f.pairName = name
	f.pairCode = append([]byte(nil), code...)
	return f.pairErr
}

func (f *fakeUI) askPIN(ctx context.Context, req port.PINRequest) ([]byte, error) {
	f.lastPIN = req
	if f.pinErr != nil {
		return nil, f.pinErr
	}
	return append([]byte(nil), f.pin...), nil
}

func (f *fakeUI) confirmApproval(ctx context.Context, req port.ConfirmRequest) error {
	f.lastConf = req
	return f.confirmErr
}

func sampleReq() port.Request {
	return port.Request{Vault: "prod", Plugin: "Linode", Reason: "API token for Linode", Label: "API token"}
}

func TestAskSecretReturnsCopyAndZerosUIBuffer(t *testing.T) {
	ui := &fakeUI{secret: []byte("s3cret-token")}
	p := newWith(ui)
	got, err := p.AskSecret(context.Background(), sampleReq())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "s3cret-token" {
		t.Fatalf("got %q", got)
	}
	if ui.lastReq.Label != "API token" || ui.lastReq.Plugin != "Linode" {
		t.Fatalf("request %+v", ui.lastReq)
	}
	wipe(got)
}

func TestAskSecretCancel(t *testing.T) {
	p := newWith(&fakeUI{secretErr: port.ErrCancelled})
	_, err := p.AskSecret(context.Background(), sampleReq())
	if !errors.Is(err, port.ErrCancelled) {
		t.Fatalf("err %v", err)
	}
}

func TestAskSecretValidates(t *testing.T) {
	p := newWith(&fakeUI{secret: []byte("x")})
	_, err := p.AskSecret(context.Background(), port.Request{})
	if err == nil {
		t.Fatal("expected validate error")
	}
}

func TestAskSecretNilContext(t *testing.T) {
	p := newWith(&fakeUI{secret: []byte("x")})
	_, err := p.AskSecret(nil, sampleReq())
	if err == nil {
		t.Fatal("expected nil context error")
	}
}

func TestShowRecoveryFormatsWords(t *testing.T) {
	ui := &fakeUI{}
	p := newWith(ui)
	code := []byte("  Legal,WINNER thank year wave sausage worth useful legal winner thank yellow\n")
	if err := p.ShowRecoveryCode(context.Background(), code); err != nil {
		t.Fatal(err)
	}
	if len(ui.shown) != 1 {
		t.Fatal("not shown")
	}
	if string(ui.shown[0]) != "legal winner thank year wave sausage worth useful legal winner thank yellow" {
		t.Fatalf("shown %q", ui.shown[0])
	}
}

func TestAskRecoveryAcceptsWords(t *testing.T) {
	ui := &fakeUI{recovery: []byte("1. legal 2. winner 3. thank 4. year 5. wave 6. sausage 7. worth 8. useful 9. legal 10. winner 11. thank 12. yellow")}
	p := newWith(ui)
	got, err := p.AskRecoveryCode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := acceptRecovery(got); err != nil {
		t.Fatal(err)
	}
}

func TestAskRecoveryRejectsJunk(t *testing.T) {
	p := newWith(&fakeUI{recovery: []byte("not-a-code")})
	_, err := p.AskRecoveryCode(context.Background())
	if err == nil {
		t.Fatal("junk accepted")
	}
}

func TestWipe(t *testing.T) {
	b := []byte("secret")
	wipe(b)
	if !bytes.Equal(b, make([]byte, 6)) {
		t.Fatalf("%v", b)
	}
}

func TestCloneAndWipe(t *testing.T) {
	src := []byte("token")
	got := cloneAndWipe(src)
	if string(got) != "token" {
		t.Fatalf("copy %q", got)
	}
	if !bytes.Equal(src, make([]byte, 5)) {
		t.Fatalf("src not wiped: %v", src)
	}
}

func TestNewReturnsPrompter(t *testing.T) {
	var p port.Prompter = New()
	if p == nil {
		t.Fatal("nil")
	}
}

func TestCheckRecoveryMatchAndMismatch(t *testing.T) {
	code := []byte("legal winner thank year wave sausage worth useful legal winner thank yellow")
	groups, err := splitGroups(code)
	if err != nil {
		t.Fatal(err)
	}
	ui := &fakeUI{}
	p := newWith(&checkUI{inner: ui, groups: groups})
	if err := p.CheckRecoveryCode(context.Background(), code); err != nil {
		t.Fatal(err)
	}
	ui.checkErr = nil
	bad := &fakeUI{checkA: []byte("zoo"), checkB: []byte("zoo")}
	p = newWith(bad)
	if err := p.CheckRecoveryCode(context.Background(), code); !errors.Is(err, port.ErrMismatch) {
		t.Fatalf("mismatch %v", err)
	}
	cancel := &fakeUI{checkErr: port.ErrCancelled}
	p = newWith(cancel)
	if err := p.CheckRecoveryCode(context.Background(), code); !errors.Is(err, port.ErrCancelled) {
		t.Fatalf("cancel %v", err)
	}
}

type checkUI struct {
	inner  *fakeUI
	groups [][]byte
}

func (c *checkUI) confirmApproval(ctx context.Context, req port.ConfirmRequest) error {
	return errors.New("unused")
}

func (c *checkUI) pick(context.Context, port.PickRequest) (int, error) {
	return 0, errors.New("unused")
}

func (c *checkUI) askPIN(ctx context.Context, req port.PINRequest) ([]byte, error) {
	return nil, errors.New("unused")
}

func (c *checkUI) askSecret(ctx context.Context, req port.Request) ([]byte, error) {
	return c.inner.askSecret(ctx, req)
}
func (c *checkUI) showRecovery(ctx context.Context, code []byte) error {
	return c.inner.showRecovery(ctx, code)
}
func (c *checkUI) askRecovery(ctx context.Context) ([]byte, error) {
	return c.inner.askRecovery(ctx)
}
func (c *checkUI) checkRecovery(ctx context.Context, groupA, groupB int) ([]byte, []byte, error) {
	c.inner.lastA, c.inner.lastB = groupA, groupB
	return append([]byte(nil), c.groups[groupA-1]...), append([]byte(nil), c.groups[groupB-1]...), nil
}
func (c *checkUI) showPairing(ctx context.Context, name string, code []byte) error {
	return c.inner.showPairing(ctx, name, code)
}
func (c *checkUI) reviewHosts(ctx context.Context, r port.HostReview) error {
	return c.inner.reviewHosts(ctx, r)
}

func TestGroupsMatchWords(t *testing.T) {
	code := []byte("legal winner thank year wave sausage worth useful legal winner thank yellow")
	if !groupsMatch(code, 1, 3, []byte("legal"), []byte(" Thank ")) {
		t.Fatal("expected match")
	}
	if groupsMatch(code, 1, 3, []byte("legal"), []byte("than")) {
		t.Fatal("a cut word must not match in the backup check")
	}
	if groupsMatch(code, 1, 3, []byte("legal"), []byte("thanks")) {
		t.Fatal("a longer word must not match")
	}
	if groupsMatch(code, 1, 3, []byte(""), []byte("thank")) {
		t.Fatal("empty matched")
	}
	for i := 0; i < 200; i++ {
		a, b, err := pickTwoGroups()
		if err != nil {
			t.Fatal(err)
		}
		if a < 1 || b > 12 || a >= b {
			t.Fatalf("positions %d %d", a, b)
		}
	}
}

func TestShowPairingCode(t *testing.T) {
	ui := &fakeUI{}
	p := newWith(ui)
	if err := p.ShowPairingCode(context.Background(), "Cursor", []byte("cvp_lab")); err != nil {
		t.Fatal(err)
	}
	if ui.pairName != "Cursor" || string(ui.pairCode) != "cvp_lab" {
		t.Fatalf("shown %q %q", ui.pairName, ui.pairCode)
	}
	ui.pairErr = port.ErrCancelled
	if err := p.ShowPairingCode(context.Background(), "Cursor", []byte("cvp_lab")); !errors.Is(err, port.ErrCancelled) {
		t.Fatalf("cancel %v", err)
	}
}

func TestAcceptRecoveryWords(t *testing.T) {
	ok := []string{
		"legal winner thank year wave sausage worth useful legal winner thank yellow",
		"LEGAL WINNER THANK YEAR WAVE SAUSAGE WORTH USEFUL LEGAL WINNER THANK YELLOW",
		"legal-winner-thank-year-wave-sausage-worth-useful-legal-winner-thank-yellow",
	}
	for _, c := range ok {
		if err := acceptRecovery([]byte(c)); err != nil {
			t.Fatalf("%q: %v", c, err)
		}
	}
	bad := []string{
		"",
		"legal winner thank",
		"ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-6789",
		"legal winner thank year wave sausage worth useful legal winner thank yellow!",
		"legal winner thank year wave sausage worth useful legal winner thank extraordinary",
	}
	for _, c := range bad {
		if err := acceptRecovery([]byte(c)); err == nil {
			t.Fatalf("%q accepted", c)
		}
	}
}

func TestReviewHostsValidatesAndPasses(t *testing.T) {
	ui := &fakeUI{}
	p := newWith(ui)
	r := port.HostReview{Vault: "prod", Plugin: "Git", Hosts: []string{"a.example.com:443", "b.example.com:443"}, Reason: "Add hosts", Fingerprint: "7F3A"}
	if err := p.ReviewHosts(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if len(ui.review.Hosts) != 2 || ui.review.Fingerprint != "7F3A" {
		t.Fatalf("review %+v", ui.review)
	}
	ui.reviewErr = port.ErrCancelled
	if err := p.ReviewHosts(context.Background(), r); err != port.ErrCancelled {
		t.Fatalf("cancel err %v", err)
	}
	bad := r
	bad.Hosts = []string{"a.example.com:443\nevil.example.com:443"}
	if err := p.ReviewHosts(context.Background(), bad); err == nil {
		t.Fatal("an address with a newline was shown")
	}
	bad = r
	bad.Hosts = nil
	if err := p.ReviewHosts(context.Background(), bad); err == nil {
		t.Fatal("an empty list was shown")
	}
}

func TestAskPINPassesTheRequestAndReturnsACopy(t *testing.T) {
	ui := &fakeUI{pin: []byte("4821")}
	p := newWith(ui)
	got, err := p.AskPIN(context.Background(), port.PINRequest{Reason: "Unlock Credential Vault", Retries: 3})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "4821" {
		t.Fatalf("got %q", got)
	}
	if ui.lastPIN.Reason != "Unlock Credential Vault" || ui.lastPIN.Retries != 3 {
		t.Fatalf("request %+v", ui.lastPIN)
	}
	wipe(got)
}

func TestAskPINCancelAndValidation(t *testing.T) {
	p := newWith(&fakeUI{pinErr: port.ErrCancelled})
	if _, err := p.AskPIN(context.Background(), port.PINRequest{Reason: "x"}); !errors.Is(err, port.ErrCancelled) {
		t.Fatalf("cancel: %v", err)
	}
	ui := &fakeUI{pin: []byte("1234")}
	p = newWith(ui)
	for _, req := range []port.PINRequest{{Reason: ""}, {Reason: "x", Retries: -1}, {Reason: "line\nbreak"}} {
		if _, err := p.AskPIN(context.Background(), req); err == nil {
			t.Fatalf("%+v was shown", req)
		}
	}
	if ui.lastPIN != (port.PINRequest{}) {
		t.Fatalf("an invalid request reached the window: %+v", ui.lastPIN)
	}
}

func TestConfirmApproval(t *testing.T) {
	ui := &fakeUI{}
	p := newWith(ui)
	req := port.ConfirmRequest{Vault: "prod", Reason: "Allow api.example.com in prod", Method: "security key"}
	if err := p.ConfirmApproval(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if ui.lastConf != req {
		t.Fatalf("request %+v", ui.lastConf)
	}
	if err := p.ConfirmApproval(context.Background(), port.ConfirmRequest{Reason: "Pair Claude", Method: "iPhone passkey"}); err != nil {
		t.Fatalf("no vault: %v", err)
	}
	p = newWith(&fakeUI{confirmErr: port.ErrCancelled})
	if err := p.ConfirmApproval(context.Background(), req); !errors.Is(err, port.ErrCancelled) {
		t.Fatalf("cancel: %v", err)
	}
	ui = &fakeUI{}
	p = newWith(ui)
	for _, bad := range []port.ConfirmRequest{{Reason: "", Method: "x"}, {Reason: "x", Method: ""}, {Reason: "a\nb", Method: "x"}} {
		if err := p.ConfirmApproval(context.Background(), bad); err == nil {
			t.Fatalf("%+v was shown", bad)
		}
	}
	if ui.lastConf != (port.ConfirmRequest{}) {
		t.Fatalf("an invalid request reached the window: %+v", ui.lastConf)
	}
}

// With the skip button (test builds), choosing it counts as a passed check;
// any other failure of the window is still a failure.
func TestCheckRecoverySkippedPasses(t *testing.T) {
	ui := &fakeUI{checkErr: errCheckSkipped}
	p := newWith(ui)
	if err := p.CheckRecoveryCode(context.Background(), []byte("legal winner thank year wave sausage worth useful legal winner thank yellow")); err != nil {
		t.Fatalf("a skipped check: %v", err)
	}
	ui.checkErr = errors.New("window failed")
	if err := p.CheckRecoveryCode(context.Background(), []byte("legal winner thank year wave sausage worth useful legal winner thank yellow")); err == nil {
		t.Fatal("another failure passed")
	}
}

func TestPick(t *testing.T) {
	ctx := context.Background()
	req := port.PickRequest{Title: "t", Empty: "none", AllGroups: "all", Groups: []string{"g"}, Rows: []port.PickRow{{Name: "a"}, {Name: "b"}}}
	if i, err := newWith(&fakeUI{picked: 1}).Pick(ctx, req); err != nil || i != 1 {
		t.Fatalf("%d, %v", i, err)
	}
	if _, err := newWith(&fakeUI{picked: 1, pickErr: port.ErrCancelled}).Pick(ctx, req); !errors.Is(err, port.ErrCancelled) {
		t.Fatal(err)
	}
	for _, i := range []int{-1, 2} {
		if _, err := newWith(&fakeUI{picked: i}).Pick(ctx, req); err == nil {
			t.Errorf("row %d of 2 was taken", i)
		}
	}
	for name, bad := range map[string]port.PickRow{"control character": {Name: "a\x1fb"}, "no name": {}, "newline in the detail": {Name: "a", Detail: "b\nc"}, "group": {Name: "a", Group: 1}} {
		r := req
		r.Rows = []port.PickRow{bad}
		if _, err := newWith(&fakeUI{}).Pick(ctx, r); err == nil {
			t.Errorf("%s: shown", name)
		}
	}
}
