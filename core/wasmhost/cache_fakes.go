//go:build fakes

package wasmhost

import (
	"errors"
	"fmt"
	"os"

	"github.com/tetratelabs/wazero"
)

// UseCompilationCacheDir keeps compiled plugin modules in dir so a later
// process can start plugins without a cold compile. Call it before the
// first Load. An empty dir is an error. A later call is a no-op: the
// first successful initialization wins.
func UseCompilationCacheDir(dir string) error {
	if dir == "" {
		return errors.New("wasmhost: compilation cache dir is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("wasmhost: compilation cache dir: %w", err)
	}
	var setupErr error
	cacheOnce.Do(func() {
		cache, err := wazero.NewCompilationCacheWithDir(dir)
		if err != nil {
			setupErr = err
			codeCache = wazero.NewCompilationCache()
			return
		}
		codeCache = cache
	})
	if setupErr != nil {
		return fmt.Errorf("wasmhost: compilation cache: %w", setupErr)
	}
	return nil
}
