//go:build !darwin

package loginbox

import (
	"time"

	port "github.com/dlebee/credential-vault/core/ports/loginbox"
)

// Config is what New needs. See the darwin build.
type Config struct {
	Dir      string
	Ready    func() bool
	MemoryMB uint64
	Limit    time.Duration
	Logf     func(format string, args ...any)
}

// Box is unavailable off macOS.
type Box struct{}

var _ port.Box = (*Box)(nil)

// New returns a box that is never available.
func New(Config) *Box { return &Box{} }

// Available is always false off macOS.
func (*Box) Available() bool { return false }

// Open always fails off macOS.
func (*Box) Open(port.Request, func()) error { return port.ErrUnavailable }

// OpenToken always fails off macOS.
func (*Box) OpenToken(port.TokenRequest, func([]byte) error, func()) error {
	return port.ErrUnavailable
}

// Close does nothing.
func (*Box) Close() {}
