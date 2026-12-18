package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/src/core/keystore"
	"github.com/dlebee/credential-vault/src/core/keystore/fake"
	"github.com/dlebee/credential-vault/src/core/recovery"
)

func setup(t *testing.T) (*fake.Store, string) {
	t.Helper()
	t.Setenv("CV_HOME", t.TempDir())
	fs := &fake.Store{}
	Use(fs)
	phrase, err := recovery.NewPhrase()
	if err != nil {
		t.Fatal(err)
	}
	if err := Init(phrase); err != nil {
		t.Fatal(err)
	}
	return fs, phrase
}

func TestCreateNeedsInit(t *testing.T) {
	t.Setenv("CV_HOME", t.TempDir())
	Use(&fake.Store{})
	if _, err := Create("dev", nil, time.Minute); err == nil || !strings.Contains(err.Error(), "cv init") {
		t.Fatalf("create before init: %v", err)
	}
}

func TestInitOnce(t *testing.T) {
	_, phrase := setup(t)
	if err := Init(phrase); err == nil {
		t.Fatal("second init accepted")
	}
}

func TestUnlockLockDeny(t *testing.T) {
	fs, _ := setup(t)
	if _, err := Create("dev", []string{"azure-cli", "kube-context"}, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := Create("dev", nil, time.Minute); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if _, err := Create("Bad Name", nil, time.Minute); err == nil {
		t.Fatal("bad name accepted")
	}
	if _, err := Create("x", []string{"nope"}, time.Minute); err == nil {
		t.Fatal("unknown provider accepted")
	}

	until, err := Unlock("dev", 0, "tests")
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(until); d < 9*time.Minute || d > 10*time.Minute {
		t.Fatalf("default window %v", d)
	}
	if !strings.Contains(fs.Prompts[0], "unlock vault \u201cdev\u201d for 10 minutes (asked by tests)") {
		t.Fatalf("prompt text %q", fs.Prompts[0])
	}
	l, _ := List()
	if !l[0].Open() {
		t.Fatal("not open after unlock")
	}
	if err := Lock("dev"); err != nil {
		t.Fatal(err)
	}
	l, _ = List()
	if l[0].Open() {
		t.Fatal("open after lock")
	}

	fs.Deny = true
	if _, err := Unlock("dev", time.Minute, "tests"); !errors.Is(err, keystore.ErrDenied) {
		t.Fatalf("cancel: %v", err)
	}
	l, _ = List()
	if l[0].Open() {
		t.Fatal("open after cancel")
	}
}

func TestTamperedVaultFile(t *testing.T) {
	setup(t)
	Create("dev", nil, time.Minute)
	p := filepath.Join(Home(), "vaults", "dev", "vault.json")
	b, _ := os.ReadFile(p)
	// Point dev's sealed key at another vault's name binding by renaming.
	os.MkdirAll(filepath.Join(Home(), "vaults", "prod"), 0o700)
	os.WriteFile(filepath.Join(Home(), "vaults", "prod", "vault.json"), []byte(strings.Replace(string(b), `"name": "dev"`, `"name": "prod"`, 1)), 0o600)
	if _, err := Unlock("prod", time.Minute, "tests"); err == nil {
		t.Fatal("dev's sealed key opened under the name prod")
	}
}

func TestFingerprintChangeAndRecover(t *testing.T) {
	fs, phrase := setup(t)
	Create("dev", nil, time.Minute)
	Create("prod", nil, time.Minute)
	fs.Invalidate()
	for _, v := range []string{"dev", "prod"} {
		if _, err := Unlock(v, time.Minute, "tests"); !errors.Is(err, keystore.ErrInvalidated) {
			t.Fatalf("%s after fingerprint change: %v", v, err)
		}
	}

	other, _ := recovery.NewPhrase()
	if _, err := RecoverAll(other); !errors.Is(err, ErrWrongPhrase) {
		t.Fatalf("other phrase: %v", err)
	}
	names, err := RecoverAll(strings.ToUpper(phrase))
	if err != nil || len(names) != 2 {
		t.Fatalf("recover: %v %v", names, err)
	}
	for _, v := range []string{"dev", "prod"} {
		if _, err := Unlock(v, time.Minute, "tests"); err != nil {
			t.Fatalf("%s after recovery: %v", v, err)
		}
	}
	// Same phrase still works for a later change.
	fs.Invalidate()
	if _, err := RecoverAll(phrase); err != nil {
		t.Fatalf("second recovery with the same phrase: %v", err)
	}
}

func TestDestroy(t *testing.T) {
	fs, _ := setup(t)
	Create("dev", nil, time.Minute)
	fs.Deny = true // destroying needs no biometrics
	if err := Destroy("dev"); err != nil {
		t.Fatal(err)
	}
	if l, _ := List(); len(l) != 0 {
		t.Fatal("still listed")
	}
}

func TestReset(t *testing.T) {
	fs, _ := setup(t)
	Create("dev", nil, time.Minute)
	Create("prod", nil, time.Minute)
	fs.Deny = true // no biometrics needed
	if err := Reset(); err != nil {
		t.Fatal(err)
	}
	if Initialized() {
		t.Fatal("still set up after reset")
	}
	if l, _ := List(); len(l) != 0 {
		t.Fatal("vaults left after reset")
	}
	if _, err := Create("dev", nil, time.Minute); err == nil {
		t.Fatal("created a vault with no recovery phrase after reset")
	}
}

func TestSetWindow(t *testing.T) {
	fs, _ := setup(t)
	Create("dev", nil, 10*time.Minute)
	fs.Deny = true
	if err := SetWindow("dev", time.Hour); !errors.Is(err, keystore.ErrDenied) {
		t.Fatalf("changed without Touch ID: %v", err)
	}
	fs.Deny = false
	if err := SetWindow("dev", 30*time.Second); err == nil {
		t.Fatal("accepted a 30 s window")
	}
	if err := SetWindow("dev", 30*time.Minute); err != nil {
		t.Fatal(err)
	}
	l, _ := List()
	if l[0].Window != 30*time.Minute {
		t.Fatalf("window %v", l[0].Window)
	}
}

func TestSetResources(t *testing.T) {
	setup(t)
	Create("dev", nil, time.Minute)
	if err := SetResources("dev", 256, 2); err == nil {
		t.Fatal("accepted 256 MB")
	}
	if err := SetResources("dev", 4096, 4); err != nil {
		t.Fatal(err)
	}
	l, _ := List()
	if l[0].MemoryMB != 4096 || l[0].CPUs != 4 {
		t.Fatalf("got %d MB, %d CPUs", l[0].MemoryMB, l[0].CPUs)
	}
}

// Windows of 1 to 4 minutes are valid, and the prompt says "1 minute", not
// "1 minutes". Under a minute, over a day or part-minutes are not.
func TestShortWindows(t *testing.T) {
	fs, _ := setup(t)
	if _, err := Create("dev", nil, time.Minute); err != nil {
		t.Fatalf("create with a 1-minute window: %v", err)
	}
	for _, d := range []time.Duration{30 * time.Second, 90 * time.Second, 25 * time.Hour} {
		if _, err := Create("bad", nil, d); err == nil {
			t.Errorf("created a vault with a %v window", d)
		}
		if err := SetWindow("dev", d); err == nil {
			t.Errorf("accepted a %v window", d)
		}
	}
	want := map[int]string{1: "1 minute", 2: "2 minutes", 3: "3 minutes", 4: "4 minutes"}
	for m := 1; m <= 4; m++ {
		d := time.Duration(m) * time.Minute
		if err := SetWindow("dev", d); err != nil {
			t.Fatalf("set %d-minute window: %v", m, err)
		}
		if got := fs.Last(); got != "let vault “dev” stay open for "+want[m]+" per unlock" {
			t.Errorf("prompt for %d: %q", m, got)
		}
		if l, _ := List(); l[0].Window != d {
			t.Errorf("window %v, want %v", l[0].Window, d)
		}
		if Human(d) != want[m] {
			t.Errorf("Human(%v) = %q", d, Human(d))
		}
	}
}
