//go:build windows

package whp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"github.com/dlebee/credential-vault/apps/bootsum"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/spec/wire"
)

const (
	bootTimeout             = 45 * time.Second
	dialAttempt             = 2 * time.Second
	haltPort                = 1032
	connectRetry            = 2 * time.Millisecond
	maxMemoryMB             = 3072 // devices start at 0xd0000000
	maxCPUs                 = 32
	defaultDiskBytes  int64 = 4 << 30
	defaultConsoleMax int64 = 1 << 20
)

// Config is what New needs.
type Config struct {
	// Images holds vmlinuz, vmlinux and initramfs.cpio, made by
	// apps/windows/images.
	Images string
	// LogDir is where console logs go; empty is each disk's folder.
	LogDir string
	// DiskBytes is the size of a new sparse disk. Zero means 4 GiB.
	DiskBytes int64
	// ConsoleMax caps a console log. Zero means 1 MiB.
	ConsoleMax int64
}

// Available reports whether this Windows can run a vault now. The error says
// what is missing.
func Available() error {
	if err := whp.Load(); err != nil {
		return errors.New("whp: the Windows feature Virtual Machine Platform is off")
	}
	v, err := capability(0)
	if err != nil {
		return fmt.Errorf("whp: %w", err)
	}
	if v[0]&0xffffffff == 0 {
		return errors.New("whp: the Windows hypervisor is not running; turn on Virtual Machine Platform and virtualization in the firmware, then restart")
	}
	return nil
}

// Hypervisor implements vm.Hypervisor.
type Hypervisor struct{ cfg Config }

var _ vm.Hypervisor = (*Hypervisor)(nil)

// New returns a hypervisor that boots the images in cfg.
func New(cfg Config) *Hypervisor { return &Hypervisor{cfg: cfg} }

// Create implements vm.Hypervisor.
func (h *Hypervisor) Create(ctx context.Context, spec vm.Spec) (vm.Machine, error) {
	if err := checkSpec(ctx, spec); err != nil {
		return nil, err
	}
	spec.DiskKey = bytes.Clone(spec.DiskKey)
	return &Machine{cfg: h.cfg, spec: spec, life: newLife(), listeners: map[uint32]*listener{}, done: make(chan struct{})}, nil
}

// checkSpec is what Create refuses. It keeps nothing of spec.
func checkSpec(ctx context.Context, spec vm.Spec) error {
	if ctx == nil {
		return errors.New("whp: create: nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("whp: create: %w", err)
	}
	if err := spec.Validate(); err != nil {
		return fmt.Errorf("whp: create: %w", err)
	}
	if spec.MemoryMB > maxMemoryMB || spec.CPUs > maxCPUs {
		return fmt.Errorf("whp: create: at most %d MiB and %d cpus: %w", maxMemoryMB, maxCPUs, vm.ErrResources)
	}
	if !vaultToken(spec.Vault) {
		return errors.New("whp: create: vault name is not a command-line token")
	}
	return nil
}

func vaultToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || i > 0 && (c >= '0' && c <= '9' || c == '-') {
			continue
		}
		return false
	}
	return s != "" && len(s) <= 63
}

// Machine is one vault VM.
type Machine struct {
	cfg  Config
	spec vm.Spec
	life *life

	mu        sync.Mutex
	guest     *machine
	disk      *os.File
	console   *boundLog
	listeners map[uint32]*listener
	done      chan struct{}
	stopOnce  sync.Once
	doneOnce  sync.Once
	asked     atomic.Bool // a VM host was told to stop it
}

var _ vm.Machine = (*Machine)(nil)

// Start boots the VM and delivers the disk key to the guest agent.
func (m *Machine) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("whp: start: nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("whp: start: %w", err)
	}
	if err := m.life.beginStart(); err != nil {
		return err
	}
	err := m.boot(ctx)
	if err == nil {
		err = m.life.markRunning()
	}
	// The key has been sent, or the start failed: either way the host
	// keeps no copy.
	wipe(m.spec.DiskKey)
	if err != nil {
		m.off(nil)
		m.life.failStart()
		return err
	}
	m.mu.Lock()
	g := m.guest
	m.mu.Unlock()
	go func() {
		if g != nil {
			<-g.done
		}
		if !m.life.stopping() { // the guest ended by itself
			m.off(vm.ErrReset)
			m.finish()
		}
	}()
	return nil
}

func (m *Machine) boot(ctx context.Context) error {
	if err := Available(); err != nil {
		return err
	}
	// A packaged app boots only the files it was built with: the disk key
	// goes to whatever boots. Each file is read once, and the bytes that
	// were hashed are the bytes the guest gets.
	pins, err := bootsum.Built()
	if err != nil {
		return fmt.Errorf("whp: images: %w", err)
	}
	var files bootFiles
	for name, to := range map[string]*[]byte{"vmlinuz": &files.bz, "vmlinux": &files.elf, "initramfs.cpio": &files.initrd} {
		b, err := os.ReadFile(filepath.Join(m.cfg.Images, name))
		if err != nil {
			return fmt.Errorf("whp: images: %w", err)
		}
		if pins != nil {
			if err := pins.CheckBytes(name, b); err != nil {
				return fmt.Errorf("whp: images: %w", err)
			}
		}
		*to = b
	}
	disk, isNew, err := openDisk(m.spec.DiskPath, or(m.cfg.DiskBytes, defaultDiskBytes))
	if err != nil {
		return fmt.Errorf("whp: disk: %w", err)
	}
	dir := m.cfg.LogDir
	if dir == "" {
		dir = filepath.Dir(m.spec.DiskPath)
	}
	console, err := openBoundLog(filepath.Join(dir, m.spec.Vault+".console.log"), or(m.cfg.ConsoleMax, defaultConsoleMax))
	if err != nil {
		_ = disk.Close()
		return fmt.Errorf("whp: console log: %w", err)
	}
	g, err := start(config{
		memMB:   m.spec.MemoryMB,
		cpus:    m.spec.CPUs,
		files:   files,
		cmdline: "console=hvc0 quiet cv.vault=" + m.spec.Vault,
		disk:    disk,
		console: func(b []byte) { _, _ = console.Write(b) },
	})
	if err != nil {
		_ = disk.Close()
		_ = console.Close()
		return fmt.Errorf("whp: %w", err)
	}
	m.mu.Lock()
	m.guest, m.disk, m.console = g, disk, console
	for port, ln := range m.listeners {
		g.vsock.listen(port, ln)
	}
	m.mu.Unlock()
	opened, err := m.deliverKey(ctx, g, isNew)
	if err != nil {
		return err
	}
	// The marks change only when this start saw the disk open with the key
	// it sent, not on the word of a guest that was sent none.
	if opened {
		if err := noteUsedDisk(m.spec.DiskPath); err != nil {
			log.Printf("whp: disk: %v", err) // the vault is open; the next start tries again
		}
	}
	return nil
}

// newMarkPath is a file kept beside a disk from the start that makes it
// until its first unlock has finished. While it is there the guest is told
// the vault is new, and only then does the guest format a disk.
func newMarkPath(disk string) string { return disk + ".new" }

// usedMarkPath is a file kept beside a disk from its first unlock on. A
// disk that has it is never new again: without the mark, a deleted disk
// would be made again, empty, and nobody told.
func usedMarkPath(disk string) string { return disk + ".used" }

// errDiskGone is a used vault's disk that is missing or empty.
var errDiskGone = errors.New("this vault's disk file is missing or empty, so the vault stays locked instead of starting over with an empty disk; put the file back, or destroy the vault and create it again")

func writeMark(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

func marked(path string) (bool, error) {
	_, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	return err == nil, err
}

// noteUsedDisk marks a disk the guest has unlocked as used. The used mark
// comes first: a stop between the two leaves both, and used wins.
func noteUsedDisk(disk string) error {
	if err := writeMark(usedMarkPath(disk)); err != nil {
		return err
	}
	if err := os.Remove(newMarkPath(disk)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func or(v, def int64) int64 {
	if v > 0 {
		return v
	}
	return def
}

// openDisk opens the disk, making it (sparse) or growing the empty file the
// engine makes. It never shrinks one. No other program can write to it while
// it is open. isNew is true until the guest has unlocked the disk once (see
// newMarkPath). A used disk that is gone or empty is errDiskGone, and no file
// is made in its place.
func openDisk(path string, size int64) (disk *os.File, isNew bool, err error) {
	if size < 1<<20 {
		return nil, false, fmt.Errorf("size %d is too small", size)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	used, err := marked(usedMarkPath(path))
	if err != nil {
		return nil, false, err
	}
	if st, err := os.Lstat(path); used && (os.IsNotExist(err) || err == nil && st.Mode().IsRegular() && st.Size() == 0) {
		return nil, false, errDiskGone
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, false, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ, nil,
		windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, false, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = errors.New("not a plain file")
	}
	if err == nil && st.Size() == 0 {
		// Before the disk grows: a start that stops in between must find
		// a disk that is still new, not one that can never be opened.
		if used {
			err = errDiskGone
		} else {
			err = writeMark(newMarkPath(path))
		}
	}
	if err == nil && !used {
		isNew, err = marked(newMarkPath(path))
	}
	if err == nil && st.Size() < size {
		var n uint32
		if err = windows.DeviceIoControl(h, windows.FSCTL_SET_SPARSE, nil, 0, nil, 0, &n, nil); err == nil {
			err = f.Truncate(size)
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, false, err
	}
	return f, isNew, nil
}

// deliverKey sends the disk key once the agent answers. opened is true
// only when this call sent the key and the guest then reported its disk
// open.
func (m *Machine) deliverKey(ctx context.Context, g *machine, isNew bool) (opened bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, bootTimeout)
	defer cancel()
	select {
	case <-g.vsock.ready:
	case <-g.done:
		return false, fmt.Errorf("whp: boot: %w (%v)", errNoGuest, g.reason.Load())
	case <-ctx.Done():
		return false, fmt.Errorf("whp: boot: the guest did not start: %w", ctx.Err())
	}
	for {
		st, err := m.agentStatus(ctx, g)
		if err == nil && st.Unlocked {
			return false, nil
		}
		if err == nil {
			break
		}
		select {
		case <-g.done:
			return false, fmt.Errorf("whp: boot: %w (%v)", errNoGuest, g.reason.Load())
		case <-ctx.Done():
			return false, fmt.Errorf("whp: boot: the guest agent did not answer: %w", err)
		case <-time.After(connectRetry):
		}
	}
	if err := m.agentUnlock(ctx, g, isNew); err != nil {
		return false, fmt.Errorf("whp: unlock: %w", err)
	}
	st, err := m.agentStatus(ctx, g)
	if err != nil {
		return false, fmt.Errorf("whp: status after unlock: %w", err)
	}
	if !st.Unlocked {
		return false, errors.New("whp: guest did not unlock its disk")
	}
	return true, nil
}

func (m *Machine) agentStatus(ctx context.Context, g *machine) (agent.Status, error) {
	var st agent.Status
	c, err := dialGuest(ctx, g, agent.DefaultVsockPort)
	if err != nil {
		return st, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "{\"op\":\"status\"}\n"); err != nil {
		return st, err
	}
	return readStatus(c)
}

func (m *Machine) agentUnlock(ctx context.Context, g *machine, isNew bool) error {
	c, err := dialGuest(ctx, g, agent.DefaultVsockPort)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	// One buffer, wiped after the write: the key is never in a string, and
	// the capacity is set so that appending never leaves a copy behind.
	const head, tail, tailNew = `{"op":"unlock","key":"`, "\"}\n", "\",\"new\":true}\n"
	line := make([]byte, 0, len(head)+base64.StdEncoding.EncodedLen(len(m.spec.DiskKey))+len(tailNew))
	line = append(line, head...)
	line = base64.StdEncoding.AppendEncode(line, m.spec.DiskKey)
	if isNew {
		line = append(line, tailNew...)
	} else {
		line = append(line, tail...)
	}
	defer wipe(line)
	if _, err := c.Write(line); err != nil {
		return err
	}
	return wire.ReadReply(c)
}

func wipe(b []byte) { clear(b) }

func dialGuest(ctx context.Context, g *machine, port uint32) (*vconn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialAttempt)
	defer cancel()
	return g.vsock.dial(port, ctx.Done())
}

// Stop asks the guest to exit, waits up to StopGrace, then forces power off.
func (m *Machine) Stop(ctx context.Context) error {
	if ctx == nil {
		return errors.New("whp: stop: nil context")
	}
	owned := false
	m.stopOnce.Do(func() { owned = true })
	if !owned || m.life.beginStop() {
		<-m.done
		return nil
	}
	m.mu.Lock()
	g := m.guest
	m.mu.Unlock()
	if g != nil {
		grace, cancel := context.WithTimeout(ctx, vm.StopGrace)
		if c, err := dialGuest(grace, g, haltPort); err == nil {
			_ = c.Close()
			select {
			case <-g.done:
			case <-grace.Done():
			}
		}
		cancel()
	}
	m.off(nil)
	m.finish()
	return nil
}

// Crash forces the VM off. Done closes and open connections reset.
func (m *Machine) Crash() error {
	if st := m.life.State(); st != vm.Running && st != vm.Stopping {
		return fmt.Errorf("whp: crash: state %s: %w", st, vm.ErrNotRunning)
	}
	m.off(vm.ErrReset)
	m.finish()
	return nil
}

// off ends the VM. Open connections then see err, or a normal close.
func (m *Machine) off(err error) {
	m.mu.Lock()
	g, disk, console := m.guest, m.disk, m.console
	m.guest, m.disk, m.console = nil, nil, nil
	m.mu.Unlock()
	if g == nil {
		return
	}
	g.stop("forced")
	g.vsock.end(err)
	g.free()
	_ = disk.Close()
	_ = console.Close()
}

func (m *Machine) finish() {
	m.life.finish()
	m.doneOnce.Do(func() {
		wipe(m.spec.DiskKey)
		m.mu.Lock()
		var lns []*listener
		for _, ln := range m.listeners {
			lns = append(lns, ln)
		}
		m.mu.Unlock()
		for _, ln := range lns {
			_ = ln.Close()
		}
		close(m.done)
	})
}

// State implements vm.Machine.
func (m *Machine) State() vm.State { return m.life.State() }

// Done implements vm.Machine.
func (m *Machine) Done() <-chan struct{} { return m.done }

// Dial connects to a vsock port inside the guest.
func (m *Machine) Dial(ctx context.Context, port uint32) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("whp: dial: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("whp: dial %d: %w", port, err)
	}
	if m.life.done() {
		return nil, fmt.Errorf("whp: dial %d: %w", port, vm.ErrDone)
	}
	m.mu.Lock()
	g := m.guest
	m.mu.Unlock()
	if g == nil || m.life.State() != vm.Running {
		return nil, fmt.Errorf("whp: dial %d: %w", port, vm.ErrNotRunning)
	}
	c, err := dialGuest(ctx, g, port)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, fmt.Errorf("whp: dial %d: %w", port, err)
	}
	return c, nil
}

// Listen accepts connections the guest opens to the host.
func (m *Machine) Listen(port uint32) (net.Listener, error) {
	if m.life.done() {
		return nil, fmt.Errorf("whp: listen %d: %w", port, vm.ErrDone)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listeners[port] != nil {
		return nil, fmt.Errorf("whp: listen %d: %w", port, vm.ErrPortInUse)
	}
	ln := newListener(port, func() { m.forget(port) })
	m.listeners[port] = ln
	if m.guest != nil {
		m.guest.vsock.listen(port, ln)
	}
	return ln, nil
}

func (m *Machine) forget(port uint32) {
	m.mu.Lock()
	delete(m.listeners, port)
	g := m.guest
	m.mu.Unlock()
	if g != nil {
		g.vsock.listen(port, nil)
	}
}
