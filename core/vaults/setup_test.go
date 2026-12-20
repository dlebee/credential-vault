//go:build fakes

package vaults_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/vaults"
)

func TestSetupSuccess(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	var shown, checked string
	f.script(biometric.Approved)
	err := f.m.Setup(context.Background(), func(code string) error {
		shown = code
		return nil
	}, func(code string) error {
		checked = code
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !codePattern.MatchString(shown) || shown != checked {
		t.Fatalf("show %q check %q", shown, checked)
	}
	if _, err := os.Stat(filepath.Join(f.root, "identity.json")); err != nil {
		t.Fatal("identity missing after setup")
	}
	list, err := f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("setup created a vault: %+v", list)
	}
	_, ok, err := f.m.Installation()
	if err != nil || !ok {
		t.Fatalf("installation ok %v err %v", ok, err)
	}
	if !hasKind(kinds(t, f.root, "_install"), vaults.AuditRecoveryCreated) {
		t.Fatal("missing recovery.created")
	}
	reqs := f.bio.Requests()
	if len(reqs) != 1 || reqs[0].Reason != vaults.SetupFinishReason {
		t.Fatalf("finish prompt %+v", reqs)
	}
	if err := f.m.Setup(context.Background(), okShow(new(string)), okCheck); !errors.Is(err, vaults.ErrExists) {
		t.Fatalf("second setup: %v", err)
	}
}

func TestSetupCancelAtShowLeavesNothing(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	err := f.m.Setup(context.Background(), func(string) error {
		return errors.New("cancelled")
	}, okCheck)
	if err == nil {
		t.Fatal("expected cancel")
	}
	assertNoSetup(t, f)
}

func TestSetupMismatchAtCheckLeavesNothing(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	err := f.m.Setup(context.Background(), func(string) error { return nil }, func(string) error {
		return errors.New("mismatch")
	})
	if err == nil {
		t.Fatal("expected mismatch")
	}
	assertNoSetup(t, f)
}

func TestSetupCancelAtTouchIDLeavesNothing(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.script(biometric.Cancelled)
	err := f.m.Setup(context.Background(), func(string) error { return nil }, okCheck)
	if !errors.Is(err, vaults.ErrNotApproved) {
		t.Fatalf("error %v", err)
	}
	assertNoSetup(t, f)
}

func TestCreateCancelAtTouchIDLeavesNoVault(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	f.setup()
	f.script(biometric.Cancelled)
	_, err := f.m.Create(context.Background(), "prod", vaults.Options{})
	if !errors.Is(err, vaults.ErrNotApproved) {
		t.Fatalf("error %v", err)
	}
	list, err := f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("list %+v", list)
	}
	if _, err := os.Stat(filepath.Join(f.root, "vaults", "prod")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("vault directory left behind")
	}
	if hasKind(auditKinds(t, f.root, "prod"), vaults.AuditCreated) {
		t.Fatal("vault.created audited for a cancelled create")
	}
	_, ok, err := f.m.Installation()
	if err != nil || !ok {
		t.Fatalf("setup done ok %v err %v", ok, err)
	}
}

func TestCreateBeforeSetupRefused(t *testing.T) {
	t.Parallel()
	f := newFix(t)
	_, err := f.m.Create(context.Background(), "prod", vaults.Options{})
	if !errors.Is(err, vaults.ErrNoSetup) {
		t.Fatalf("error %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.root, "identity.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("create without setup wrote identity")
	}
	list, err := f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("list %+v", list)
	}
}

func assertNoSetup(t *testing.T, f *fix) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(f.root, "identity.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("identity left behind")
	}
	_, ok, err := f.m.Installation()
	if err != nil || ok {
		t.Fatalf("installation ok %v err %v", ok, err)
	}
	list, err := f.m.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("vaults left behind: %+v", list)
	}
	if _, err := os.Stat(filepath.Join(f.root, "vaults")); err == nil {
		ents, err := os.ReadDir(filepath.Join(f.root, "vaults"))
		if err != nil {
			t.Fatal(err)
		}
		if len(ents) != 0 {
			t.Fatalf("vault dirs left behind: %v", ents)
		}
	}
	if n := f.enc.Keys(); n != 0 {
		t.Fatalf("sealer still holds %d keys", n)
	}
	if hasKind(auditKinds(t, f.root, "_install"), vaults.AuditRecoveryCreated) {
		t.Fatal("recovery.created left behind")
	}
}

func auditKinds(t *testing.T, root, name string) []string {
	t.Helper()
	if _, err := os.Stat(filepath.Join(root, "audit", name)); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return kinds(t, root, name)
}
