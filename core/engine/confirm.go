package engine

import (
	"context"
	"errors"
	"fmt"

	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/vaults"
)

// approvalConfirm turns the prompt's confirmation window into the vault
// manager's ApprovalConfirm. A cancel is "not approved". Nil when the
// prompt has no confirmation window: methods that cannot show an
// approval's reason then do not approve actions.
func approvalConfirm(p prompt.Prompter) vaults.ApprovalConfirm {
	c, ok := p.(prompt.Confirmer)
	if !ok || c == nil {
		return nil
	}
	return func(ctx context.Context, vault, reason, method string) error {
		err := c.ConfirmApproval(ctx, prompt.ConfirmRequest{Vault: vault, Reason: reason, Method: method})
		if errors.Is(err, prompt.ErrCancelled) {
			return fmt.Errorf("%w: %w", sealer.ErrNotApproved, err)
		}
		return err
	}
}
