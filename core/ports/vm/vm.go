// Package vm is the port for a vault's virtual machine.
//
// The core depends only on this package. A release build supplies a
// hypervisor backed by the operating system's virtualization API. Tests
// supply the fake in core/fakes/vm, which is compiled only when the fakes
// build tag is set.
//
// A machine has no network device. The host dials vsock ports inside the
// guest, and the guest dials ports the host is listening on. The disk key
// crosses that link once, at boot.
package vm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// State is where a machine is in its life.
//
// The zero State is unset. It is not [Stopped].
type State string

const (
	// Stopped means the machine has not been started, or it has finished
	// after [Machine.Stop] or a crash.
	Stopped State = "stopped"
	// Starting means [Machine.Start] is in progress. Dial fails.
	Starting State = "starting"
	// Running means the guest has its disk key and the host may dial.
	Running State = "running"
	// Stopping means Stop has asked the guest to exit and has not yet
	// forced power off.
	Stopping State = "stopping"
)

// Valid reports whether s is one of the four lifecycle states.
func (s State) Valid() bool {
	switch s {
	case Stopped, Starting, Running, Stopping:
		return true
	default:
		return false
	}
}

// String returns the state name. An unset or unknown state is marked so a
// log cannot read it as stopped.
func (s State) String() string {
	if s.Valid() {
		return string(s)
	}
	if s == "" {
		return "vm.State(unset)"
	}
	return fmt.Sprintf("vm.State(%q)", string(s))
}

const (
	// KeyPort is the guest vsock port that receives the disk key once, at
	// boot. The previous macOS VM and its guest used this port. Lab e03
	// proved the key can cross vsock; that lab listened on a different port.
	KeyPort uint32 = 1023

	// EgressPort is the host port the guest dials for outbound connections.
	// The egress proxy listens here. The previous macOS VM used this port.
	EgressPort uint32 = 3128

	// MaxDiskKey is the most bytes a disk key may contain. The boot frame
	// is one line, so the size has a hard cap.
	MaxDiskKey = 4096

	// StopGrace is how long Stop waits for the guest to exit after it is
	// asked, before open connections are closed. The previous VM used the
	// same budget for its final sync. A context deadline on Stop ends the
	// wait sooner.
	StopGrace = 3 * time.Second
)

// Spec describes one vault machine. Create does not boot it.
type Spec struct {
	// Vault is the vault this machine belongs to.
	Vault string
	// MemoryMB is the guest memory in mebibytes. It must be at least 1.
	// The previous app treated 0 as 1024; callers pass the real size.
	MemoryMB int
	// CPUs is the number of virtual CPUs. It must be at least 1.
	// The previous app treated 0 as 2; callers pass the real count.
	CPUs int
	// DiskPath is the host path of the encrypted disk image.
	DiskPath string
	// DiskKey is delivered to the guest over vsock on [KeyPort] during
	// Start. Empty is refused. The slice is copied; callers may wipe theirs.
	DiskKey []byte
}

// Errors from [Spec.Validate] and from [Hypervisor] and [Machine] methods.
// Method errors wrap these with context.
var (
	// ErrEmptyVault means Spec.Vault is empty.
	ErrEmptyVault = errors.New("vault name is empty")
	// ErrResources means memory or CPU count is not positive.
	ErrResources = errors.New("memory and cpu must be positive")
	// ErrEmptyDiskPath means Spec.DiskPath is empty.
	ErrEmptyDiskPath = errors.New("disk path is empty")
	// ErrEmptyDiskKey means the disk key has no bytes.
	ErrEmptyDiskKey = errors.New("disk key is empty")
	// ErrDiskKeyTooLong means the disk key is longer than [MaxDiskKey].
	ErrDiskKeyTooLong = errors.New("disk key is too long")
	// ErrNotRunning means Dial was used while State was not Running.
	ErrNotRunning = errors.New("machine is not running")
	// ErrDone means the machine has finished and will not start again.
	ErrDone = errors.New("machine is stopped")
	// ErrAlreadyStarted means Start was called on a machine that is
	// starting or running.
	ErrAlreadyStarted = errors.New("machine already started")
	// ErrPortInUse means Listen was called for a port that already has a
	// listener on that side of the link.
	ErrPortInUse = errors.New("port is already in use")
	// ErrRefused means Dial found no listener on that port.
	ErrRefused = errors.New("connection refused")
	// ErrReset means the machine crashed and the connection was reset.
	// Stop closes connections instead, and reads then see a normal close.
	ErrReset = errors.New("connection reset by peer")
	// ErrLineTooLong means a boot frame line exceeded its cap. The caller
	// closes the connection. The unread tail is left where it was.
	ErrLineTooLong = errors.New("line is too long")
)

// Hypervisor creates machines. Create does not boot them.
type Hypervisor interface {
	// Create checks spec and returns a Stopped machine. An empty disk key
	// is refused. The machine is not running until Start.
	Create(ctx context.Context, spec Spec) (Machine, error)
}

// Machine is one vault VM.
//
// A Start that fails before Running leaves Done open so the same machine
// can be started again. After Stop or a crash, Done is closed and Start
// returns [ErrDone].
type Machine interface {
	// Start boots the machine and delivers Spec.DiskKey to the guest on
	// KeyPort. On success State is Running.
	Start(ctx context.Context) error
	// Stop asks the guest to exit, waits up to StopGrace or until ctx ends,
	// then closes every connection.
	Stop(ctx context.Context) error
	// State reports the lifecycle state.
	State() State
	// Dial connects to a vsock port inside the guest. It fails unless State
	// is Running.
	Dial(ctx context.Context, port uint32) (net.Conn, error)
	// Listen accepts connections the guest opens to the host. The egress
	// proxy listens on EgressPort. Listen may be called before Start so the
	// listener is ready when the guest boots.
	Listen(port uint32) (net.Listener, error)
	// Done is closed when the machine has finished, including after a crash.
	Done() <-chan struct{}
}

// Validate checks that spec can be handed to a hypervisor.
// The disk image is not opened.
func (s Spec) Validate() error {
	if err := checkSpec(s); err != nil {
		return fmt.Errorf("vm: %w", err)
	}
	return nil
}

func checkSpec(s Spec) error {
	if s.Vault == "" {
		return ErrEmptyVault
	}
	if s.MemoryMB < 1 {
		return fmt.Errorf("memory %d MiB: %w", s.MemoryMB, ErrResources)
	}
	if s.CPUs < 1 {
		return fmt.Errorf("%d cpus: %w", s.CPUs, ErrResources)
	}
	if s.DiskPath == "" {
		return ErrEmptyDiskPath
	}
	if err := checkDiskKey(s.DiskKey); err != nil {
		return err
	}
	return nil
}

func checkDiskKey(key []byte) error {
	if len(key) == 0 {
		return ErrEmptyDiskKey
	}
	if len(key) > MaxDiskKey {
		return fmt.Errorf("disk key is %d bytes: %w", len(key), ErrDiskKeyTooLong)
	}
	return nil
}
