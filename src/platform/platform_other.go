//go:build !darwin

package platform

import (
	"context"

	"github.com/dlebee/credential-vault/src/core/keystore"
)

// KeyStore returns a keystore that refuses everything: no implementation
// for this OS yet (Windows: TPM + Windows Hello is planned).
func KeyStore() keystore.Store { return unsupported{} }

type unsupported struct{}

func (unsupported) Name() string                   { return "unsupported" }
func (unsupported) Create() (*keystore.Key, error) { return nil, keystore.ErrUnsupported }
func (unsupported) Agree(*keystore.Key, []byte, string) ([]byte, error) {
	return nil, keystore.ErrUnsupported
}
func (unsupported) AgreeContext(context.Context, *keystore.Key, []byte, string) ([]byte, error) {
	return nil, keystore.ErrUnsupported
}
func (unsupported) Verify(context.Context, string) error { return keystore.ErrUnsupported }
