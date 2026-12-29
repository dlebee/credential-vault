package onepassword

import (
	"context"
	"errors"
	"time"

	"github.com/dlebee/credential-vault/core/ports/secretbridge"
)

const (
	// readLimit is how long one read may take, the person's answer to
	// 1Password's own prompt included.
	readLimit = 2 * time.Minute
	// valueMax is the longest secret taken, the same as for a typed one.
	valueMax = 64 << 10
)

// runner starts op with args and returns its standard output, at most
// valueMax+1 bytes of it. The caller wipes the bytes, on an error too.
type runner func(ctx context.Context, args []string) ([]byte, error)

// Read implements secretbridge.Bridge.
func (b *Bridge) Read(ctx context.Context, ref secretbridge.Ref) ([]byte, error) {
	set := b.settings()
	if !Supported || !set.On {
		return nil, errOff
	}
	if !ValidAccount(set.Account) {
		return nil, errAccount
	}
	// The caller's Ref is not trusted to be one Parse made, and its account
	// must be the one op is started with below: settings are asked once.
	if again, err := parse([]byte(ref.Text), set.Account); err != nil || again != ref {
		return nil, errChanged
	}
	// Without its cache op leaves no daemon of its own behind.
	args := []string{"read", "--no-newline", "--cache=false"}
	if set.Account != "" {
		args = append(args, "--account", set.Account)
	}
	rctx, cancel := context.WithTimeout(ctx, readLimit)
	defer cancel()
	out, err := b.run(rctx, append(args, ref.Text))
	switch {
	case ctx.Err() != nil:
		err = ctx.Err()
	case rctx.Err() != nil:
		err = errTimeout
	case err != nil:
		if !errors.Is(err, secretbridge.ErrRead) {
			err = errFailed
		}
	case len(out) == 0:
		err = errEmpty
	case len(out) > valueMax:
		err = errTooLong
	}
	if err != nil {
		clear(out)
		return nil, err
	}
	return out, nil
}
