//go:build !darwin

package platform

import "github.com/dlebee/credential-vault/src/core/runner"

// StartVault is not available on this OS yet.
func StartVault(runner.Spec, []byte) (runner.Vault, error) { return nil, runner.ErrUnsupported }
