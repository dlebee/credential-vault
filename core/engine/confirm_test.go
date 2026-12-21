package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

type stubConfirm struct {
	prompt.Prompter
	got []prompt.ConfirmRequest
	err error
}

func (s *stubConfirm) ConfirmApproval(_ context.Context, req prompt.ConfirmRequest) error {
	s.got = append(s.got, req)
	return s.err
}

func TestApprovalConfirm(t *testing.T) {
	if approvalConfirm(nil) != nil {
		t.Fatal("a confirmation without a prompt")
	}
	s := &stubConfirm{}
	f := approvalConfirm(s)
	if err := f(context.Background(), "prod", "Allow api.example.com in prod", "security key"); err != nil {
		t.Fatal(err)
	}
	want := prompt.ConfirmRequest{Vault: "prod", Reason: "Allow api.example.com in prod", Method: "security key"}
	if len(s.got) != 1 || s.got[0] != want {
		t.Fatalf("shown %+v", s.got)
	}
	s.err = prompt.ErrCancelled
	if err := f(context.Background(), "", "Pair Claude", "iPhone passkey"); !errors.Is(err, sealer.ErrNotApproved) || !errors.Is(err, prompt.ErrCancelled) {
		t.Fatalf("cancel: %v", err)
	}
	s.err = errors.New("window failed")
	if err := f(context.Background(), "", "Pair Claude", "iPhone passkey"); err == nil || errors.Is(err, sealer.ErrNotApproved) {
		t.Fatalf("a failed window must not read as a decline or a yes: %v", err)
	}
}
