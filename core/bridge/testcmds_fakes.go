//go:build fakes

package bridge

import (
	"context"
	"encoding/json"
	"errors"
)

func init() {
	// setup.skipRecovery: test builds can skip showing the recovery code in
	// setup. The code is still made and sealed.
	testCommands["setup.skipRecovery"] = func(b *Bridge, ctx context.Context, _ json.RawMessage) (any, error) {
		s, ok := b.core.(interface{ SetupRecoverySkip(context.Context) error })
		if !ok {
			return nil, errors.New("not available")
		}
		if err := s.SetupRecoverySkip(ctx); err != nil {
			return nil, err
		}
		return b.core.SetupOptions(ctx), nil
	}
}
