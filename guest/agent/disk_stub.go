//go:build !linux

package agent

import (
	"context"
	"errors"
)

func (l LUKS) open(ctx context.Context, key []byte) error {
	return errors.New("luks: not supported on this os")
}
