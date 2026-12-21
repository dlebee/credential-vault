//go:build fakes

package biometric

import (
	"context"
	"sync"

	port "github.com/dlebee/credential-vault/core/ports/biometric"
)

// Checker is a settable Touch ID availability for tests. The zero value
// reports Available.
type Checker struct {
	mu sync.Mutex
	a  port.Availability
}

var _ port.Checker = (*Checker)(nil)

// Set changes what Availability reports.
func (c *Checker) Set(a port.Availability) {
	c.mu.Lock()
	c.a = a
	c.mu.Unlock()
}

// Availability implements core/ports/biometric.Checker.
func (c *Checker) Availability(context.Context) port.Availability {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.a == "" {
		return port.Available
	}
	return c.a
}
