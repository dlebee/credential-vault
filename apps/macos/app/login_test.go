package main

import (
	"errors"
	"testing"
)

type fakeLogin struct {
	on    bool
	calls int
	err   error
}

func (f *fakeLogin) SetEnabled(on bool) error {
	f.calls++
	f.on = on
	return f.err
}

func TestSyncStartAtLogin(t *testing.T) {
	f := &fakeLogin{}
	if err := SyncStartAtLogin(f, true); err != nil {
		t.Fatal(err)
	}
	if !f.on || f.calls != 1 {
		t.Fatalf("register: %+v", f)
	}
	if err := SyncStartAtLogin(f, false); err != nil {
		t.Fatal(err)
	}
	if f.on || f.calls != 2 {
		t.Fatalf("unregister: %+v", f)
	}
}

func TestSyncStartAtLoginError(t *testing.T) {
	f := &fakeLogin{err: errors.New("not in Applications")}
	if err := SyncStartAtLogin(f, true); err == nil {
		t.Fatal("expected error")
	}
}

func TestSyncStartAtLoginNil(t *testing.T) {
	if err := SyncStartAtLogin(nil, true); err != nil {
		t.Fatal(err)
	}
}
