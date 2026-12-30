package onepassword

import (
	"context"
	"errors"
	"time"

	"github.com/dlebee/credential-vault/core/ports/secretbridge"
)

const (
	// readLimit is how long one run of op may take, the person's answer to
	// 1Password's own prompt included.
	readLimit = 2 * time.Minute
	// valueMax is the longest secret taken, the same as for a typed one.
	valueMax = 64 << 10
)

// runner starts op with args and returns its standard output, at most max+1
// bytes of it. The caller wipes the bytes, on an error too.
type runner func(ctx context.Context, args []string, max int) ([]byte, error)

// op runs op once: the command, the flags every run has, and rest. The result
// is at most max bytes; an error is one the app words, or ctx's. failed is the
// error for an op that ended badly: op's own text can name items.
func (p *pick) op(ctx context.Context, account string, max int, failed error, command []string, rest ...string) ([]byte, error) {
	// Without its cache op leaves no daemon of its own behind.
	args := append(append([]string{}, command...), "--cache=false")
	if account != "" {
		args = append(args, "--account", account)
	}
	rctx, cancel := context.WithTimeout(ctx, readLimit)
	defer cancel()
	out, err := p.run(rctx, append(args, rest...), max)
	switch {
	case ctx.Err() != nil:
		err = ctx.Err()
	case rctx.Err() != nil:
		err = errTimeout
	case err != nil:
		if !errors.Is(err, secretbridge.ErrRead) {
			err = failed
		}
	case len(out) > max && max == valueMax:
		err = errTooLong
	case len(out) > max:
		err = errTooBig // a list or an item, not a value
	}
	if err != nil {
		clear(out)
		return nil, err
	}
	return out, nil
}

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
	p := b.pick(ctx) // a session for this one read
	defer p.Close()
	return notEmpty(p.op(ctx, set.Account, valueMax, errFailed, []string{"read", "--no-newline"}, ref.Text))
}

func notEmpty(value []byte, err error) ([]byte, error) {
	if err == nil && len(value) == 0 {
		return nil, errEmpty
	}
	return value, err
}
