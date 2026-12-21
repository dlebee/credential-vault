package passkey

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	port "github.com/dlebee/credential-vault/core/ports/passkey"
)

// stub stands in for the system: no sheet ever appears in these tests.
type stub struct {
	code   int32
	detail string
	out    [][]byte
	asked  int
}

func (s *stub) available() (int32, string) { return s.code, s.detail }
func (s *stub) register(context.Context, string, string) ([]byte, int32, string) {
	s.asked++
	return []byte{1, 2, 3}, 0, ""
}
func (s *stub) assert(context.Context, string, []byte, [][]byte) ([][]byte, int32, string) {
	s.asked++
	return s.out, 0, ""
}

func TestMapCodes(t *testing.T) {
	for _, c := range []struct {
		code int32
		want error
	}{{codeNotApproved, port.ErrNotApproved}, {codeWithdrawn, port.ErrNotApproved}, {codeUnavailable, port.ErrUnavailable}, {codeNoPRF, port.ErrNoPRF}} {
		if err := mapCode(c.code, "x"); !errors.Is(err, c.want) {
			t.Errorf("code %d: %v, want %v", c.code, err, c.want)
		}
	}
	if mapCode(codeOK, "") != nil || mapCode(codeError, "") == nil {
		t.Error("ok and error codes")
	}
}

func TestUnavailableShowsNothing(t *testing.T) {
	s := &stub{code: codeUnavailable, detail: "no entitlement"}
	p := &Passkey{n: s}
	if _, err := p.Register(context.Background(), "x.test", "LAB TEST"); !errors.Is(err, port.ErrUnavailable) || s.asked != 0 {
		t.Fatalf("register: %v, asked %d", err, s.asked)
	}
	cred := port.Credential{ID: []byte{1}, RP: "x.test"}
	if _, err := p.Assert(context.Background(), cred, [][]byte{{1}}, "x"); !errors.Is(err, port.ErrUnavailable) || s.asked != 0 {
		t.Fatalf("assert: %v, asked %d", err, s.asked)
	}
}

func TestAssertChecksItsInput(t *testing.T) {
	s := &stub{out: [][]byte{make([]byte, 32)}}
	p := &Passkey{n: s}
	cred := port.Credential{ID: []byte{1}, RP: "x.test"}
	for name, c := range map[string]struct {
		cred  port.Credential
		salts [][]byte
	}{
		"no salt":     {cred, nil},
		"three salts": {cred, [][]byte{{1}, {2}, {3}}},
		"empty salt":  {cred, [][]byte{{}}},
		"no id":       {port.Credential{RP: "x.test"}, [][]byte{{1}}},
		"no rp":       {port.Credential{ID: []byte{1}}, [][]byte{{1}}},
	} {
		if _, err := p.Assert(context.Background(), c.cred, c.salts, "x"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if s.asked != 0 {
		t.Fatalf("bad input reached the system %d times", s.asked)
	}
	if out, err := p.Assert(context.Background(), cred, [][]byte{{1}}, "x"); err != nil || len(out) != 1 {
		t.Fatalf("good request: %v", err)
	}
}

// The real library in a test binary has no entitlement: Available says so
// and no sheet is shown. Skipped off darwin, where the stub says the same.
func TestRealLibraryIsUnavailableWithoutEntitlement(t *testing.T) {
	if err := New().Available(context.Background()); !errors.Is(err, port.ErrUnavailable) {
		t.Fatalf("Available() = %v, want ErrUnavailable in a test binary", err)
	}
}

func TestNilProviderIsUnavailableNotAPanic(t *testing.T) {
	var p *Passkey // a typed nil inside port.Passkey is not a nil interface
	var iface port.Passkey = p
	if err := iface.Available(context.Background()); !errors.Is(err, port.ErrUnavailable) {
		t.Fatalf("Available: %v", err)
	}
	if _, err := iface.Register(context.Background(), "x.test", "LAB TEST"); !errors.Is(err, port.ErrUnavailable) {
		t.Fatalf("Register: %v", err)
	}
	cred := port.Credential{ID: []byte{1}, RP: "x.test"}
	if _, err := iface.Assert(context.Background(), cred, [][]byte{{1}}, "x"); !errors.Is(err, port.ErrUnavailable) {
		t.Fatalf("Assert: %v", err)
	}
	if _, err := (&Passkey{}).Assert(context.Background(), cred, [][]byte{{1}}, "x"); !errors.Is(err, port.ErrUnavailable) {
		t.Fatalf("zero provider: %v", err)
	}
}

// slow holds every assert until released and records how many ran at once.
type slow struct {
	mu          sync.Mutex
	running, hi int
	gate        chan struct{}
}

func (s *slow) available() (int32, string) { return 0, "" }
func (s *slow) register(context.Context, string, string) ([]byte, int32, string) {
	return []byte{1}, 0, ""
}
func (s *slow) assert(ctx context.Context, _ string, _ []byte, _ [][]byte) ([][]byte, int32, string) {
	s.mu.Lock()
	s.running++
	if s.running > s.hi {
		s.hi = s.running
	}
	s.mu.Unlock()
	<-s.gate
	s.mu.Lock()
	s.running--
	s.mu.Unlock()
	return [][]byte{make([]byte, 32)}, 0, ""
}

func TestOneSheetAtATime(t *testing.T) {
	s := &slow{gate: make(chan struct{})}
	p := &Passkey{n: s}
	cred := port.Credential{ID: []byte{1}, RP: "x.test"}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.Assert(context.Background(), cred, [][]byte{{1}}, "x"); err != nil {
				t.Error(err)
			}
		}()
	}
	for i := 0; i < 4; i++ {
		time.Sleep(20 * time.Millisecond)
		s.gate <- struct{}{}
	}
	wg.Wait()
	if s.hi != 1 {
		t.Fatalf("%d sheets at once, want 1", s.hi)
	}
}

func TestWaitingRequestEndsWithItsContext(t *testing.T) {
	s := &slow{gate: make(chan struct{})}
	p := &Passkey{n: s}
	cred := port.Credential{ID: []byte{1}, RP: "x.test"}
	first := make(chan error, 1)
	go func() {
		_, err := p.Assert(context.Background(), cred, [][]byte{{1}}, "x")
		first <- err
	}()
	time.Sleep(50 * time.Millisecond) // the first request holds the slot
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := p.Assert(ctx, cred, [][]byte{{1}}, "x"); !errors.Is(err, port.ErrNotApproved) {
		t.Fatalf("waiting request: %v, want ErrNotApproved", err)
	}
	s.gate <- struct{}{}
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}
