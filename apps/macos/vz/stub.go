//go:build !darwin || !cgo

package vz

import (
	"context"
	"fmt"

	"github.com/dlebee/credential-vault/core/ports/vm"
)

// Hypervisor is unavailable off macOS with cgo.
type Hypervisor struct{}

// New returns a hypervisor that refuses every Create.
func New(cfg Config) *Hypervisor { return &Hypervisor{} }

// Create implements vm.Hypervisor.
func (h *Hypervisor) Create(ctx context.Context, spec vm.Spec) (vm.Machine, error) {
	return nil, fmt.Errorf("vz: Virtualization.framework requires darwin and cgo")
}
