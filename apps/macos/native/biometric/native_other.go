//go:build !(darwin && cgo)

package biometric

import (
	"context"
	"errors"
)

type nativeEvaluator struct{}

func (nativeEvaluator) evaluate(context.Context, string, bool) (int32, string, error) {
	return 0, "", errors.New("biometric: Touch ID requires darwin with cgo")
}

func nativeAvailable() int32 { return codeError }
