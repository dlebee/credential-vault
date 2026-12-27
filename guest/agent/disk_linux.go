//go:build linux

package agent

import "context"

func (l LUKS) open(ctx context.Context, key []byte) error { return l.openAndMount(ctx, key) }
