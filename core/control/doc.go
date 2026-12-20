// Package control routes a plugin's daemon calls into the vault.
//
// plugin.wasm asks the app to call one of its daemons. This package dials
// the vault supervisor over the machine's vsock link, one control connection
// per plugin, and forwards the daemon's own JSON-RPC. The open line is the
// plugin id. Each later line is a daemon name wrapped around one JSON-RPC
// message, as spec/wire defines it.
//
// Callers register a plugin with the daemon names from its manifest. A call
// to any other name fails before a byte is written. A locked vault fails
// before a dial. Notifications the daemons send (messages with no id) are
// handed to the plugin's handler.
package control
