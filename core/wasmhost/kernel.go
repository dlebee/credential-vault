package wasmhost

import _ "embed"

// kernelWasm is Extism's runtime kernel, v1.7.0, copied from lab e20.
// The PDKs move bytes through this module. The plugin never sees its memory.
//
//go:embed kernel/extism-runtime.wasm
var kernelWasm []byte
