//go:build windows && !testbuild

package prompt

// TestBuild is for testing by hand (apps/windows/build -test): remote screens
// and screenshot programs can see these windows, the check of the recovery
// words can be skipped as in the Mac's test builds, and every window says so.
const TestBuild = false

const drawn = "Drawn by Credential Vault"
