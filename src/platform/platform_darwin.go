//go:build darwin

// Package platform picks the keystore for the OS cv is built for.
package platform

import (
	"github.com/dlebee/credential-vault/src/core/keystore"
	"github.com/dlebee/credential-vault/src/macos/enclave"
)

// KeyStore returns this OS's keystore.
func KeyStore() keystore.Store { return enclave.Store{} }
