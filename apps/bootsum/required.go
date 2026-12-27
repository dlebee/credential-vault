//go:build production

package bootsum

// Required is true in a packaged build: no digests means no boot.
const Required = true
