//go:build darwin && cgo

package vz

import (
	"bytes"
	"context"
	"fmt"

	"github.com/dlebee/credential-vault/core/ports/vm"
)

// Hypervisor creates vault machines on Virtualization.framework.
type Hypervisor struct {
	cfg Config
}

var _ vm.Hypervisor = (*Hypervisor)(nil)

// New returns a hypervisor that boots guests from cfg.Images.
func New(cfg Config) *Hypervisor {
	return &Hypervisor{cfg: cfg}
}

// Create implements vm.Hypervisor. The machine is Stopped until Start.
func (h *Hypervisor) Create(ctx context.Context, spec vm.Spec) (vm.Machine, error) {
	if h == nil {
		return nil, fmt.Errorf("vz: create: nil hypervisor")
	}
	if ctx == nil {
		return nil, fmt.Errorf("vz: create: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("vz: create: %w", err)
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("vz: create: %w", err)
	}
	if _, err := kernelCmdline(spec.Vault); err != nil {
		return nil, err
	}
	// The machine's copy lives until Start has sent it, or failed.
	spec.DiskKey = bytes.Clone(spec.DiskKey)
	return newMachine(h.cfg, spec), nil
}
