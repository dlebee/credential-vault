//go:build !(darwin && cgo)

package sealer

import (
	"context"
	"errors"
)

type realNative struct{}

func (realNative) create(string, string, Policy) ([]byte, error) {
	return nil, errors.New("sealer: Secure Enclave requires darwin with cgo")
}

func (realNative) wrap(string, string, []byte, []byte) ([]byte, int32, string) {
	return nil, codeError, "Secure Enclave requires darwin with cgo"
}

func (realNative) unwrap(context.Context, string, string, []byte, string) ([]byte, []byte, int32, string) {
	return nil, nil, codeError, "Secure Enclave requires darwin with cgo"
}

func (realNative) public(string, string) ([]byte, int32, string) {
	return nil, codeError, "Secure Enclave requires darwin with cgo"
}

func (realNative) delete(string, string) (int32, string) {
	return codeError, "Secure Enclave requires darwin with cgo"
}
