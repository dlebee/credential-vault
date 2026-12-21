//go:build !(darwin && cgo)

package sealer

import (
	"context"
	"errors"
)

type realNative struct{}

func (realNative) create(string, string, Policy) error {
	return errors.New("sealer: Secure Enclave requires darwin with cgo")
}

func (realNative) wrap(string, string, []byte) ([]byte, int32, string) {
	return nil, codeError, "Secure Enclave requires darwin with cgo"
}

func (realNative) unwrap(context.Context, string, string, []byte, string) ([]byte, int32, string) {
	return nil, codeError, "Secure Enclave requires darwin with cgo"
}

func (realNative) delete(string, string) (int32, string) {
	return codeError, "Secure Enclave requires darwin with cgo"
}
