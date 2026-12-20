package wasmhost

import (
	"context"
	"crypto/sha256"
	"sync"

	"github.com/tetratelabs/wazero"
)

// The compiled machine code is reused across plugin runtimes. The key is
// the SHA-256 of the wasm bytes. wazero's own cache hashes those bytes
// with SHA-256 as well, and mixes in the close-on-context flag, which is
// always on here. The memory cap is applied when the module is
// instantiated, so two plugins that share bytes and differ only in
// MaxPages still hit this cache.
var (
	cacheOnce sync.Once
	codeCache wazero.CompilationCache

	cacheMu   sync.Mutex
	cacheKeys = map[[32]byte]struct{}{}
	cacheMiss uint64
)

func sharedCache() wazero.CompilationCache {
	cacheOnce.Do(func() {
		codeCache = wazero.NewCompilationCache()
	})
	return codeCache
}

func compileCached(ctx context.Context, rt wazero.Runtime, wasm []byte) (wazero.CompiledModule, error) {
	sum := sha256.Sum256(wasm)
	mod, err := rt.CompileModule(ctx, wasm)
	if err != nil {
		return nil, err
	}
	cacheMu.Lock()
	if _, ok := cacheKeys[sum]; !ok {
		cacheKeys[sum] = struct{}{}
		cacheMiss++
	}
	cacheMu.Unlock()
	return mod, nil
}

func cacheMisses() uint64 {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	return cacheMiss
}

func cacheHas(sum [32]byte) bool {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	_, ok := cacheKeys[sum]
	return ok
}
