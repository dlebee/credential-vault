//go:build darwin && cgo

package vz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/Code-Hex/vz/v3"
	"github.com/dlebee/credential-vault/apps/bootsum"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/spec/wire"
)

const (
	dialAttempt = 2 * time.Second
	agentPort   = agent.DefaultVsockPort
	haltPort    = 1032
)

// Machine is one vault VM.
type Machine struct {
	cfg  Config
	spec vm.Spec
	life *life

	mu        sync.Mutex
	vz        *vz.VirtualMachine
	sock      *vz.VirtioSocketDevice
	console   *boundLog
	consoleR  *os.File
	consoleW  *os.File
	serialIn  *os.File
	staged    *stagedImages
	listeners map[uint32]*hostListener
	conns     map[*trackedConn]struct{}
	done      chan struct{}
	watchStop chan struct{}
	stopOnce  sync.Once
	doneOnce  sync.Once
	crash     bool
}

var _ vm.Machine = (*Machine)(nil)

func newMachine(cfg Config, spec vm.Spec) *Machine {
	return &Machine{
		cfg:       cfg,
		spec:      spec,
		life:      newLife(),
		listeners: map[uint32]*hostListener{},
		conns:     map[*trackedConn]struct{}{},
		done:      make(chan struct{}),
		watchStop: make(chan struct{}),
	}
}

// Start boots the VM and delivers the disk key to the guest agent.
func (m *Machine) Start(ctx context.Context) error {
	if m == nil {
		return errors.New("vz: start: nil machine")
	}
	if ctx == nil {
		return errors.New("vz: start: nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("vz: start: %w", err)
	}
	if err := m.life.beginStart(); err != nil {
		return err
	}
	if err := m.boot(ctx); err != nil {
		m.abortBoot()
		return err
	}
	if err := m.life.markRunning(); err != nil {
		m.abortBoot()
		return err
	}
	go m.watch()
	return nil
}

func (m *Machine) boot(ctx context.Context) error {
	images, err := findImages(m.cfg.Images, m.cfg.arch())
	if err != nil {
		return err
	}
	// A packaged app boots only the kernel and initramfs it was built
	// with: the disk key goes to whatever boots.
	pins, err := bootsum.Built()
	if err != nil {
		return fmt.Errorf("vz: images: %w", err)
	}
	if pins != nil {
		base, err := stageBase()
		if err != nil {
			return fmt.Errorf("vz: images: %w", err)
		}
		staged, err := stageImages(images, pins, base)
		if err != nil {
			return fmt.Errorf("vz: images: %w", err)
		}
		m.mu.Lock()
		m.staged = staged
		m.mu.Unlock()
		images = imageFiles{Kernel: staged.Kernel, Initrd: staged.Initrd}
	}
	made, err := ensureDisk(m.spec.DiskPath, m.cfg.diskBytes())
	if err != nil {
		return fmt.Errorf("vz: disk: %w", err)
	}
	isNew, err := noteNewDisk(m.spec.DiskPath, made)
	if err != nil {
		return fmt.Errorf("vz: disk: %w", err)
	}
	cmdline, err := kernelCmdline(m.spec.Vault)
	if err != nil {
		return err
	}
	boot, err := vz.NewLinuxBootLoader(images.Kernel, vz.WithInitrd(images.Initrd), vz.WithCommandLine(cmdline))
	if err != nil {
		return fmt.Errorf("vz: boot loader: %w", err)
	}
	cfg, err := vz.NewVirtualMachineConfiguration(boot, uint(m.spec.CPUs), uint64(m.spec.MemoryMB)*1024*1024)
	if err != nil {
		return fmt.Errorf("vz: config: %w", err)
	}

	logPath := consolePath(m.cfg, m.spec.Vault, m.spec.DiskPath)
	blog, err := openBoundLog(logPath, m.cfg.consoleMax())
	if err != nil {
		return fmt.Errorf("vz: console log: %w", err)
	}
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		_ = blog.Close()
		return err
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		_ = devnull.Close()
		_ = blog.Close()
		return err
	}
	att, err := vz.NewFileHandleSerialPortAttachment(devnull, pw)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		_ = devnull.Close()
		_ = blog.Close()
		return fmt.Errorf("vz: serial: %w", err)
	}
	con, err := vz.NewVirtioConsoleDeviceSerialPortConfiguration(att)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		_ = devnull.Close()
		_ = blog.Close()
		return err
	}
	cfg.SetSerialPortsVirtualMachineConfiguration([]*vz.VirtioConsoleDeviceSerialPortConfiguration{con})

	dataAtt, err := vz.NewDiskImageStorageDeviceAttachment(m.spec.DiskPath, false)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		_ = devnull.Close()
		_ = blog.Close()
		return fmt.Errorf("vz: disk attach: %w", err)
	}
	block, err := vz.NewVirtioBlockDeviceConfiguration(dataAtt)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		_ = devnull.Close()
		_ = blog.Close()
		return err
	}
	cfg.SetStorageDevicesVirtualMachineConfiguration([]vz.StorageDeviceConfiguration{block})

	vs, err := vz.NewVirtioSocketDeviceConfiguration()
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		_ = devnull.Close()
		_ = blog.Close()
		return err
	}
	cfg.SetSocketDevicesVirtualMachineConfiguration([]vz.SocketDeviceConfiguration{vs})
	ent, err := vz.NewVirtioEntropyDeviceConfiguration()
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		_ = devnull.Close()
		_ = blog.Close()
		return err
	}
	cfg.SetEntropyDevicesVirtualMachineConfiguration([]*vz.VirtioEntropyDeviceConfiguration{ent})
	// No network device: egress is vsock only.

	if ok, err := cfg.Validate(); !ok || err != nil {
		_ = pr.Close()
		_ = pw.Close()
		_ = devnull.Close()
		_ = blog.Close()
		return fmt.Errorf("vz: invalid config: %v", err)
	}
	machine, err := vz.NewVirtualMachine(cfg)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		_ = devnull.Close()
		_ = blog.Close()
		return fmt.Errorf("vz: create vm: %w", err)
	}
	socks := machine.SocketDevices()
	if len(socks) == 0 {
		_ = pr.Close()
		_ = pw.Close()
		_ = devnull.Close()
		_ = blog.Close()
		return errors.New("vz: no vsock device")
	}

	m.mu.Lock()
	m.vz = machine
	m.sock = socks[0]
	m.console = blog
	m.consoleR = pr
	m.consoleW = pw
	m.serialIn = devnull
	pending := m.listeners
	m.mu.Unlock()

	go func() { _, _ = io.Copy(blog, pr) }()

	for port, ln := range pending {
		if err := ln.bind(socks[0]); err != nil {
			return fmt.Errorf("vz: listen %d: %w", port, err)
		}
	}

	if err := machine.Start(); err != nil {
		return fmt.Errorf("vz: start: %w", err)
	}
	// The key is sent only if the boot files are still the checked ones,
	// and it is wiped here whether or not the guest took it.
	m.mu.Lock()
	staged := m.staged
	m.mu.Unlock()
	err = deliverDiskKey(ctx, m, m.spec.DiskKey, isNew, staged.confirm)
	m.dropStaged()
	if err != nil {
		return err
	}
	clearNewDisk(m.spec.DiskPath)
	m.closeSerialIn()
	return nil
}

func (m *Machine) closeSerialIn() {
	m.mu.Lock()
	f := m.serialIn
	m.serialIn = nil
	m.mu.Unlock()
	if f != nil {
		_ = f.Close()
	}
}

// dropStaged removes the checked copy of the boot files.
func (m *Machine) dropStaged() {
	m.mu.Lock()
	s := m.staged
	m.staged = nil
	m.mu.Unlock()
	s.close()
}

func (m *Machine) agentStatus(ctx context.Context) (agent.Status, error) {
	c, err := m.dialGuest(ctx, agentPort, true)
	if err != nil {
		return agent.Status{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeJSONLine(c, map[string]any{"op": "status"}); err != nil {
		return agent.Status{}, err
	}
	var st agent.Status
	if err := json.NewDecoder(c).Decode(&st); err != nil {
		return agent.Status{}, err
	}
	return st, nil
}

// agentSend writes one request line to the guest agent and reads its
// reply. The first unlock of a new disk formats it, which takes longer.
func (m *Machine) agentSend(ctx context.Context, line []byte) error {
	c, err := m.dialGuest(ctx, agentPort, true)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := c.Write(line); err != nil {
		return err
	}
	return wire.ReadReply(c)
}

func writeJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

func (m *Machine) abortBoot() {
	// A start that failed before the key was sent still holds it.
	wipe(m.spec.DiskKey)
	m.forceOff(false)
	m.life.failStart()
	m.mu.Lock()
	m.vz = nil
	m.sock = nil
	m.mu.Unlock()
}

// Stop asks the guest to exit, waits up to StopGrace, then forces power off.
func (m *Machine) Stop(ctx context.Context) error {
	if m == nil {
		return errors.New("vz: stop: nil machine")
	}
	if ctx == nil {
		return errors.New("vz: stop: nil context")
	}
	owned := false
	m.stopOnce.Do(func() { owned = true })
	if !owned {
		<-m.done
		return nil
	}
	if m.life.beginStop() {
		<-m.done
		return nil
	}
	m.mu.Lock()
	machine := m.vz
	m.mu.Unlock()
	if machine != nil && machine.CanRequestStop() {
		_, _ = machine.RequestStop()
	}
	m.askGuestHalt()
	grace := vm.StopGrace
	timer := time.NewTimer(grace)
	defer timer.Stop()
	stopped := make(chan struct{})
	go func() {
		m.waitGuestStop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-timer.C:
	case <-ctx.Done():
	case <-m.done:
	}
	m.forceOff(false)
	m.finish(false)
	return nil
}

func (m *Machine) waitGuestStop() {
	for i := 0; i < 60; i++ {
		if m.guestStopped() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// askGuestHalt dials the guest halt port so /init can power off.
// RequestStop is an ACPI power-button event; this guest kernel does
// not deliver it to PID 1, so vsock is the graceful path.
func (m *Machine) askGuestHalt() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := m.dialGuest(ctx, haltPort, true)
	if err != nil {
		return
	}
	_ = c.Close()
}

// Crash forces the VM off. Done closes and open connections reset.
func (m *Machine) Crash() error {
	if m == nil {
		return errors.New("vz: crash: nil machine")
	}
	st := m.life.State()
	if m.life.done() {
		return fmt.Errorf("vz: crash: %w", vm.ErrDone)
	}
	if st != vm.Running && st != vm.Stopping {
		return fmt.Errorf("vz: crash: state %s: %w", st, vm.ErrNotRunning)
	}
	m.forceOff(true)
	m.finish(true)
	return nil
}

func (m *Machine) watch() {
	m.mu.Lock()
	machine := m.vz
	m.mu.Unlock()
	if machine == nil {
		return
	}
	notify := machine.StateChangedNotify()
	for {
		select {
		case <-m.watchStop:
			return
		case <-m.done:
			return
		case st, ok := <-notify:
			if !ok {
				return
			}
			if st == vz.VirtualMachineStateStopped || st == vz.VirtualMachineStateError {
				if m.life.stopping() {
					return
				}
				m.forceOff(true)
				m.finish(true)
				return
			}
		}
	}
}

func (m *Machine) guestStopped() bool {
	m.mu.Lock()
	machine := m.vz
	m.mu.Unlock()
	if machine == nil {
		return true
	}
	s := machine.State()
	return s == vz.VirtualMachineStateStopped || s == vz.VirtualMachineStateError
}

func (m *Machine) forceOff(reset bool) {
	m.mu.Lock()
	machine := m.vz
	conns := m.conns
	m.conns = map[*trackedConn]struct{}{}
	listeners := m.listeners
	m.mu.Unlock()
	if machine != nil && machine.CanStop() && !m.guestStopped() {
		_ = machine.Stop()
	}
	for _, ln := range listeners {
		_ = ln.Close()
	}
	for c := range conns {
		if reset {
			c.markReset()
		}
		_ = c.Close()
	}
	m.closeConsole()
	m.closeSerialIn()
	m.dropStaged()
}

func (m *Machine) finish(reset bool) {
	m.life.finish()
	m.doneOnce.Do(func() {
		close(m.watchStop)
		close(m.done)
	})
	_ = reset
}

func (m *Machine) closeConsole() {
	m.mu.Lock()
	r, w, blog := m.consoleR, m.consoleW, m.console
	m.consoleR, m.consoleW, m.console = nil, nil, nil
	m.mu.Unlock()
	if w != nil {
		_ = w.Close()
	}
	if r != nil {
		_ = r.Close()
	}
	if blog != nil {
		_ = blog.Close()
	}
}

// State implements vm.Machine.
func (m *Machine) State() vm.State {
	if m == nil {
		return ""
	}
	return m.life.State()
}

// Done implements vm.Machine.
func (m *Machine) Done() <-chan struct{} {
	if m == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return m.done
}

// Dial connects to a vsock port inside the guest.
func (m *Machine) Dial(ctx context.Context, port uint32) (net.Conn, error) {
	if m == nil {
		return nil, errors.New("vz: dial: nil machine")
	}
	if ctx == nil {
		return nil, errors.New("vz: dial: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("vz: dial %d: %w", port, err)
	}
	if m.life.done() {
		return nil, fmt.Errorf("vz: dial %d: %w", port, vm.ErrDone)
	}
	if m.life.State() != vm.Running {
		return nil, fmt.Errorf("vz: dial %d: %w", port, vm.ErrNotRunning)
	}
	return m.dialGuest(ctx, port, false)
}

func (m *Machine) dialGuest(ctx context.Context, port uint32, boot bool) (net.Conn, error) {
	m.mu.Lock()
	sock := m.sock
	finished := m.life.done()
	m.mu.Unlock()
	if finished {
		return nil, fmt.Errorf("vz: dial %d: %w", port, vm.ErrDone)
	}
	if sock == nil {
		return nil, fmt.Errorf("vz: dial %d: %w", port, vm.ErrNotRunning)
	}
	if !boot && m.life.State() != vm.Running {
		return nil, fmt.Errorf("vz: dial %d: %w", port, vm.ErrNotRunning)
	}

	type res struct {
		c   *vz.VirtioSocketConnection
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := sock.Connect(port)
		ch <- res{c, err}
	}()
	timeout := dialAttempt
	if d, ok := ctx.Deadline(); ok {
		if left := time.Until(d); left < timeout {
			timeout = left
		}
	}
	if timeout <= 0 {
		return nil, fmt.Errorf("vz: dial %d: %w", port, context.DeadlineExceeded)
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.err != nil {
			if r.c != nil {
				_ = r.c.Close()
			}
			return nil, fmt.Errorf("vz: dial %d: %w", port, vm.ErrRefused)
		}
		tc := m.track(r.c)
		if tc == nil {
			_ = r.c.Close()
			return nil, fmt.Errorf("vz: dial %d: %w", port, vm.ErrDone)
		}
		return tc, nil
	case <-timer.C:
		go func() {
			r := <-ch
			if r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, fmt.Errorf("vz: dial %d: %w", port, vm.ErrRefused)
	case <-ctx.Done():
		go func() {
			r := <-ch
			if r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, fmt.Errorf("vz: dial %d: %w", port, ctx.Err())
	}
}

// Listen accepts connections the guest opens to the host.
func (m *Machine) Listen(port uint32) (net.Listener, error) {
	if m == nil {
		return nil, errors.New("vz: listen: nil machine")
	}
	if m.life.done() {
		return nil, fmt.Errorf("vz: listen %d: %w", port, vm.ErrDone)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.listeners[port]; ok {
		return nil, fmt.Errorf("vz: listen %d: %w", port, vm.ErrPortInUse)
	}
	ln := newHostListener(port, func() { m.forget(port) })
	m.listeners[port] = ln
	if m.sock != nil {
		if err := ln.bind(m.sock); err != nil {
			delete(m.listeners, port)
			return nil, err
		}
	}
	return &trackingListener{Listener: ln, m: m}, nil
}

type trackingListener struct {
	net.Listener
	m *Machine
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tc := l.m.track(c)
	if tc == nil {
		_ = c.Close()
		return nil, vm.ErrDone
	}
	return tc, nil
}

func (l *trackingListener) Close() error {
	return l.Listener.Close()
}

func (m *Machine) forget(port uint32) {
	m.mu.Lock()
	delete(m.listeners, port)
	m.mu.Unlock()
}

func (m *Machine) track(c net.Conn) *trackedConn {
	tc := &trackedConn{Conn: c, m: m}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.life.done() {
		return nil
	}
	m.conns[tc] = struct{}{}
	return tc
}

func (m *Machine) untrack(c *trackedConn) {
	m.mu.Lock()
	delete(m.conns, c)
	m.mu.Unlock()
}

type trackedConn struct {
	net.Conn
	m     *Machine
	mu    sync.Mutex
	reset bool
}

func (c *trackedConn) markReset() {
	c.mu.Lock()
	c.reset = true
	c.mu.Unlock()
}

func (c *trackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.mu.Lock()
		reset := c.reset
		c.mu.Unlock()
		if reset {
			return n, vm.ErrReset
		}
	}
	return n, err
}

func (c *trackedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		c.mu.Lock()
		reset := c.reset
		c.mu.Unlock()
		if reset {
			return n, vm.ErrReset
		}
	}
	return n, err
}

func (c *trackedConn) Close() error {
	c.m.untrack(c)
	return c.Conn.Close()
}

// hostListener is a vsock listener that can be created before the VM exists.
type hostListener struct {
	port   uint32
	forget func()

	mu     sync.Mutex
	real   net.Listener
	closed bool
	ready  chan struct{}
	once   sync.Once
}

func newHostListener(port uint32, forget func()) *hostListener {
	return &hostListener{port: port, forget: forget, ready: make(chan struct{})}
}

func (l *hostListener) bind(sock *vz.VirtioSocketDevice) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return net.ErrClosed
	}
	if l.real != nil {
		return nil
	}
	real, err := sock.Listen(l.port)
	if err != nil {
		return err
	}
	l.real = real
	l.once.Do(func() { close(l.ready) })
	return nil
}

func (l *hostListener) Accept() (net.Conn, error) {
	select {
	case <-l.ready:
	}
	l.mu.Lock()
	real := l.real
	closed := l.closed
	l.mu.Unlock()
	if closed || real == nil {
		return nil, net.ErrClosed
	}
	c, err := real.Accept()
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (l *hostListener) Close() error {
	l.mu.Lock()
	l.closed = true
	real := l.real
	l.mu.Unlock()
	l.once.Do(func() { close(l.ready) })
	if l.forget != nil {
		l.forget()
	}
	if real != nil {
		return real.Close()
	}
	return nil
}

func (l *hostListener) Addr() net.Addr {
	return vsockAddr{port: l.port}
}

type vsockAddr struct{ port uint32 }

func (a vsockAddr) Network() string { return "vsock" }
func (a vsockAddr) String() string  { return fmt.Sprintf(":%d", a.port) }
