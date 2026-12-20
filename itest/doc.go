//go:build fakes

// Package itest is the rewrite's backbone integration suite.
// It runs the real engine, guest agent, supervisor, plugin.wasm files and
// daemons against fake Touch ID, a fake Secure Enclave, a fake VM, and a
// fake internet. Every file is built only with -tags fakes.
package itest
