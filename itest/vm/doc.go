// Package vmtest is the real-VM plugin tier. Tests boot a vault with
// Virtualization.framework, install official plugins from this checkout,
// and run each tool's check. Touch ID and the Secure Enclave are fakes.
// They need the "vmtest" and "fakes" build tags, a signed test binary,
// and the kernel and initramfs from apps/macos/images. They are not part
// of make test.
package vmtest
