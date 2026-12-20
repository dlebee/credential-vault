// Package wasmhost runs one credential-vault plugin.wasm.
//
// The guest is an Extism plugin. It exports start, stop, ui, and merge.
// It asks the app for something by calling cv, which carries one JSON-RPC
// message from spec/protocol. cv's argument and result are Extism kernel
// offsets; the length of each offset is the other half of the spec's
// cv.host(ptr, len) -> (ptr, len). Plugins built with the Extism PDKs
// import that function from extism:host/user.
//
// Load compiles the module, with a cache keyed by the SHA-256 of the
// bytes, and instantiates it under Limits. Call runs one exported method.
// A trap, a memory overrun, or a cancelled context stops that call and
// is returned as an error. It does not crash the process.
package wasmhost
