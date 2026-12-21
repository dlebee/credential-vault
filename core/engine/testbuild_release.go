//go:build !fakes

package engine

// testBuild is false in release builds: no skipping the recovery code.
const testBuild = false
