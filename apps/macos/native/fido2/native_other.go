//go:build !((darwin || linux) && cgo)

package fido2

import (
	"context"
	"errors"

	port "github.com/dlebee/credential-vault/core/ports/fido2"
)

// Token is a stub: security keys need cgo and libfido2.
type Token struct{}

var _ port.Token = (*Token)(nil)

var errNoCgo = errors.New("fido2: security keys need cgo and libfido2")

// New returns a token that finds no key.
func New() *Token { return &Token{} }

func (*Token) Present(context.Context) bool { return false }
func (*Token) Enroll(context.Context, string, port.PINFunc) (port.Credential, error) {
	return port.Credential{}, errNoCgo
}
func (*Token) Secret(context.Context, string, port.Credential, port.PINFunc, []byte) ([]byte, error) {
	return nil, errNoCgo
}
