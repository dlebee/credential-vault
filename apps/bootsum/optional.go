//go:build !production

package bootsum

// Required is false in a development build: with no digests linked in,
// the images are booted as they are.
const Required = false
