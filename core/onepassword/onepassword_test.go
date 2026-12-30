package onepassword

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/secretbridge"
)

func bridgeWith(s Settings, run runner) *Bridge {
	b := New(func() Settings { return s })
	b.start = always(run)
	return b
}

func always(run runner) func(context.Context) (runner, func()) {
	return func(context.Context) (runner, func()) { return run, func() {} }
}

func TestParse(t *testing.T) {
	b := New(func() Settings { return Settings{} })
	for in, want := range map[string]secretbridge.Ref{
		"op://Employee/Linode/credential":                     {Vault: "Employee", Item: "Linode", Field: "credential", Text: "op://Employee/Linode/credential"},
		" \"op://My team/db prod/admin/password\"\n":          {Vault: "My team", Item: "db prod", Field: "admin/password", Text: "op://My team/db prod/admin/password"},
		"op://Employee/GitHub/private key?ssh-format=openssh": {Vault: "Employee", Item: "GitHub", Field: "private key", Text: "op://Employee/GitHub/private key?ssh-format=openssh"},
	} {
		if !b.IsRef([]byte(in)) {
			t.Errorf("%q is not taken for a reference", in)
		}
		if got, err := b.Parse([]byte(in)); err != nil || got != want {
			t.Errorf("Parse(%q) = %+v, %v", in, got, err)
		}
	}
	for _, in := range []string{
		"", "op://", "op://a/b", "op://a/b/c/d/e", "op://a//c", "op://a/ b/c", "op://a/b /c",
		"op://a/b/c?attribute=otp", "op://a/b/c?ssh-format=other", "op://a/b/c?ssh-format=openssh&attribute=otp",
		"op://a/b/c?ssh-format=openssh?ssh-format=openssh", "op://a/b?ssh-format=openssh/c", "op://a/b/?ssh-format=openssh", "op://a/b\u202e/c", "op://a/“b”/c", "op://a/b\n/c", "--help",
		"op://a/b/" + strings.Repeat("c", maxRef),
	} {
		_, err := b.Parse([]byte(in))
		if err == nil {
			t.Errorf("Parse(%q) was accepted", in)
		} else if len(in) > 8 && strings.Contains(err.Error(), in) {
			t.Errorf("the error quotes %q", in)
		}
	}
	if b.IsRef([]byte("dop_v1_0123")) {
		t.Error("a token was taken for a reference")
	}
}

func TestValidAccount(t *testing.T) {
	for in, want := range map[string]bool{"": true, "team.1password.com": true, "ABCDEF0123": true, "--help": false, "a b": false, "a/b": false} {
		if ValidAccount(in) != want {
			t.Errorf("ValidAccount(%q) = %v", in, !want)
		}
	}
}

func TestRead(t *testing.T) {
	if !Supported {
		t.Skip("macOS only")
	}
	ctx := context.Background()
	var got []string
	ok := func(_ context.Context, args []string, _ int) ([]byte, error) { got = args; return []byte("FAKE"), nil }
	b := bridgeWith(Settings{On: true, Account: "team.1password.com"}, ok)
	ref, err := b.Parse([]byte("op://Lab/item/field"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := b.Read(ctx, ref)
	if err != nil || string(v) != "FAKE" {
		t.Fatalf("Read = %q, %v", v, err)
	}
	if s := strings.Join(got, " "); s != "read --no-newline --cache=false --account team.1password.com op://Lab/item/field" {
		t.Fatalf("op started with %q", s)
	}

	got = nil
	other := ref
	other.Item = "something else" // the approval would name another item than op reads
	for name, c := range map[string]struct {
		set Settings
		ref secretbridge.Ref
	}{
		"off":         {Settings{}, ref},
		"bad account": {Settings{On: true, Account: "-x"}, ref},
		"changed ref": {Settings{On: true, Account: ref.Account}, other},
	} {
		if v, err := bridgeWith(c.set, ok).Read(ctx, c.ref); err == nil || v != nil || got != nil {
			t.Errorf("%s: %q, %v, op args %v", name, v, err, got)
		}
	}

	plain := ref
	plain.Account = ""
	leak := []byte("half a secret")
	for name, c := range map[string]struct {
		run  runner
		want error
	}{
		"op failed": {func(context.Context, []string, int) ([]byte, error) {
			return leak, errors.New("item Linode in Employee")
		}, errFailed},
		"no op":    {func(context.Context, []string, int) ([]byte, error) { return nil, errNoOp }, errNoOp},
		"empty":    {func(context.Context, []string, int) ([]byte, error) { return nil, nil }, errEmpty},
		"too long": {func(context.Context, []string, int) ([]byte, error) { return make([]byte, valueMax+1), nil }, errTooLong},
	} {
		v, err := bridgeWith(Settings{On: true}, c.run).Read(ctx, plain)
		if v != nil || !errors.Is(err, c.want) || !errors.Is(err, secretbridge.ErrRead) {
			t.Errorf("%s: %q, %v", name, v, err)
		}
	}
	changed := bridgeWith(Settings{On: true, Account: "other.1password.com"}, ok)
	if _, err := changed.Read(ctx, ref); !errors.Is(err, errChanged) {
		t.Errorf("read from an account that was not approved: %v", err)
	}
	// The setting flips between two looks at it.
	looks := 0
	flip := New(func() Settings {
		looks++
		if looks%2 == 1 {
			return Settings{On: true, Account: "other.1password.com"}
		}
		return Settings{On: true, Account: ref.Account}
	})
	flip.start = always(ok)
	if _, err := flip.Read(ctx, ref); !errors.Is(err, errChanged) {
		t.Errorf("a setting that flips: %v", err)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := bridgeWith(Settings{On: true}, func(context.Context, []string, int) ([]byte, error) { return []byte("FAKE"), nil }).Read(gone, plain); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	if string(leak) != strings.Repeat("\x00", len(leak)) {
		t.Error("the output of a failed op was not wiped")
	}
}
