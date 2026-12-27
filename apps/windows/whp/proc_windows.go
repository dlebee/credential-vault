//go:build windows

package whp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/xtaci/smux"
	"golang.org/x/sys/windows"

	"github.com/dlebee/credential-vault/core/ports/vm"
)

// Windows runs one VM with memory per process, so each vault's VM gets a
// process of its own: the app starts itself again with HostArg. The two talk
// over the child's standard input and output, which no other program can open.
//
// The first stream carries requests and answers, one JSON object per line.
// Every other stream is one vsock connection: a JSON line saying which port,
// an answer line when the app dials, then records (see procConn).
//
// The child ends with its VM. If it ends without being asked to, connections
// are reset, as they are when a VM crashes.

// HostArg is the argument that makes the program a VM host: main must call
// Host when os.Args[1] is it.
const HostArg = "vm-host"

type procCall struct {
	Op   string   `json:"op"` // start, stop, listen, unlisten
	Conf *Config  `json:"conf,omitempty"`
	Spec *vm.Spec `json:"spec,omitempty"`
	Port uint32   `json:"port,omitempty"`
}

type procReply struct {
	Code string `json:"code,omitempty"`
	Text string `json:"text,omitempty"`
}

type procHello struct {
	Port uint32        `json:"port"`
	Wait time.Duration `json:"wait,omitempty"`
}

var procErrs = map[string]error{
	"refused": vm.ErrRefused, "notrunning": vm.ErrNotRunning, "done": vm.ErrDone,
	"inuse": vm.ErrPortInUse, "started": vm.ErrAlreadyStarted, "deadline": context.DeadlineExceeded,
}

func toReply(err error) procReply {
	if err == nil {
		return procReply{}
	}
	for c, e := range procErrs {
		if errors.Is(err, e) {
			return procReply{Code: c, Text: err.Error()}
		}
	}
	return procReply{Code: "error", Text: err.Error()}
}

type procErr struct {
	text string
	is   error
}

func (e procErr) Error() string { return e.text }
func (e procErr) Unwrap() error { return e.is }

func (r procReply) err() error {
	if r.Code == "" {
		return nil
	}
	return procErr{r.Text, procErrs[r.Code]}
}

func procMux() *smux.Config {
	c := smux.DefaultConfig()
	c.Version = 2
	c.KeepAliveDisabled = true // a dead process closes its pipes
	c.MaxFrameSize = 60 << 10
	c.MaxReceiveBuffer = 32 << 20
	c.MaxStreamBuffer = 1 << 20
	return c
}

// procConn is one connection between the processes. A stream alone cannot tell
// "I have sent everything" from "I am gone", so data goes in records: a 2-byte
// length and that many bytes. Length 0 means everything was sent. Closing the
// stream means gone.
type procConn struct {
	st *smux.Stream
	// lost says the other process ended without closing anything.
	lost func() bool

	rmu   sync.Mutex
	head  []byte // a length read in part when a deadline struck
	left  int
	ended bool

	wmu    sync.Mutex
	wended bool
	werr   error // a record was cut short: nothing more can be sent
	closed atomic.Bool
}

const procRecord = 32 << 10

func (c *procConn) why(err error) error {
	switch {
	case c.closed.Load():
		return net.ErrClosed
	case errors.Is(err, smux.ErrTimeout):
		return os.ErrDeadlineExceeded
	case c.lost != nil && c.lost():
		return vm.ErrReset
	}
	return err
}

func (c *procConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	for c.left == 0 {
		if c.ended {
			if c.closed.Load() {
				return 0, net.ErrClosed
			}
			return 0, io.EOF
		}
		var b [2]byte
		n, err := c.st.Read(b[:2-len(c.head)])
		c.head = append(c.head, b[:n]...)
		if len(c.head) < 2 {
			if err != nil {
				return 0, c.why(err)
			}
			continue
		}
		c.left = int(binary.BigEndian.Uint16(c.head))
		c.ended = c.left == 0
		c.head = c.head[:0]
	}
	n, err := c.st.Read(p[:min(len(p), c.left)])
	c.left -= n
	if n == 0 && err != nil {
		return 0, c.why(err)
	}
	return n, nil
}

func (c *procConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wended {
		return 0, io.ErrClosedPipe
	}
	done := 0
	for done < len(p) {
		if c.werr != nil {
			return done, c.werr
		}
		n := min(len(p)-done, procRecord)
		rec := append(binary.BigEndian.AppendUint16(make([]byte, 0, n+2), uint16(n)), p[done:done+n]...)
		k, err := c.st.Write(rec)
		if err != nil {
			err = c.why(err)
			if k > 0 {
				c.werr = err
			}
			return done + max(0, k-2), err
		}
		done += n
	}
	return done, nil
}

// CloseWrite says everything was sent; reading goes on.
func (c *procConn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wended || c.werr != nil {
		return c.werr
	}
	c.wended = true
	if _, err := c.st.Write([]byte{0, 0}); err != nil {
		return c.why(err)
	}
	return nil
}

func (c *procConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	_ = c.st.Close()
	return nil
}

func (c *procConn) SetDeadline(t time.Time) error      { return c.st.SetDeadline(t) }
func (c *procConn) SetReadDeadline(t time.Time) error  { return c.st.SetReadDeadline(t) }
func (c *procConn) SetWriteDeadline(t time.Time) error { return c.st.SetWriteDeadline(t) }
func (c *procConn) LocalAddr() net.Addr                { return addr{} }
func (c *procConn) RemoteAddr() net.Addr               { return addr{} }

// readLine reads one JSON line without taking bytes after it.
func readLine(r io.Reader, v any) error {
	// A line may carry the disk key: it is read into one buffer that never
	// grows, and the buffer is wiped once the line has been decoded.
	line := make([]byte, 0, 1<<16+1)
	defer func() { clear(line[:cap(line)]) }()
	var b [1]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return err
		}
		if b[0] == '\n' {
			return json.Unmarshal(line, v)
		}
		if line = append(line, b[0]); len(line) > 1<<16 {
			return errors.New("whp: line too long")
		}
	}
}

func writeLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err == nil {
		// A line may carry the disk key: wipe the buffer that was written,
		// which is another one when the newline did not fit in the first.
		line := append(b, '\n')
		_, err = w.Write(line)
		clear(line)
	}
	clear(b)
	return err
}

// ---- the child ----

type duplex struct {
	io.Reader
	io.WriteCloser
}

// Host runs one VM for the program that started this one, and returns the exit
// code. It ends when that program closes the pipe or ends.
func Host() int {
	sess, err := smux.Server(duplex{os.Stdin, os.Stdout}, procMux())
	if err != nil {
		return 2
	}
	ctl, err := sess.AcceptStream()
	if err != nil {
		return 2
	}
	var first procCall
	if err := readLine(ctl, &first); err != nil || first.Conf == nil || first.Spec == nil {
		return 2
	}
	made, err := New(*first.Conf).Create(context.Background(), *first.Spec)
	clear(first.Spec.DiskKey)
	if writeLine(ctl, toReply(err)) != nil || err != nil {
		return 2
	}
	m := made.(*Machine)
	go func() {
		for {
			st, err := sess.AcceptStream()
			if err != nil {
				os.Exit(1) // the app is gone, and so is its vault
			}
			go hostDial(m, st)
		}
	}()
	// The VM ended by itself: leave at once, so that its connections read as
	// reset and not as closed.
	go func() {
		<-m.Done()
		if !m.asked.Load() {
			os.Exit(1)
		}
	}()
	br := bufio.NewReader(ctl)
	for {
		var c procCall
		if err := readLine(br, &c); err != nil {
			return 1
		}
		var err error
		switch c.Op {
		case "start":
			err = m.Start(context.Background())
		case "listen":
			var ln net.Listener
			if ln, err = m.Listen(c.Port); err == nil {
				go hostAccept(sess, ln, c.Port)
			}
		case "unlisten":
			m.mu.Lock()
			ln := m.listeners[c.Port]
			m.mu.Unlock()
			if ln != nil {
				err = ln.Close()
			}
		case "stop":
			m.asked.Store(true)
			err = m.Stop(context.Background())
			time.Sleep(20 * time.Millisecond) // the last bytes and closes go out first
		default:
			err = errors.New("whp: unknown request")
		}
		if writeLine(ctl, toReply(err)) != nil {
			return 1
		}
	}
}

func hostDial(m *Machine, st *smux.Stream) {
	var h procHello
	if err := readLine(st, &h); err != nil {
		_ = st.Close()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), h.Wait)
	c, err := m.Dial(ctx, h.Port)
	cancel()
	if werr := writeLine(st, toReply(err)); werr != nil || err != nil {
		if c != nil {
			_ = c.Close()
		}
		_ = st.Close()
		return
	}
	join(c.(*vconn), &procConn{st: st})
}

func hostAccept(sess *smux.Session, ln net.Listener, port uint32) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			st, err := sess.OpenStream()
			if err != nil {
				_ = c.Close()
				return
			}
			if err := writeLine(st, procHello{Port: port}); err != nil {
				_ = c.Close()
				_ = st.Close()
				return
			}
			join(c.(*vconn), &procConn{st: st})
		}()
	}
}

// join copies both ways until both sides are done or one is gone.
func join(v *vconn, p *procConn) {
	up := make(chan struct{})
	go func() {
		defer close(up)
		_, err := io.Copy(p, v)
		if errors.Is(err, vm.ErrReset) {
			select {} // the VM crashed: this process is about to end
		}
		_ = p.CloseWrite()
	}()
	_, _ = io.Copy(v, p)
	p.rmu.Lock()
	half := p.ended
	p.rmu.Unlock()
	if half {
		_ = v.CloseWrite()
		<-up
		// The app has not closed yet: it may still be reading what came last.
		_, _ = p.st.Read(make([]byte, 1))
	}
	_ = v.Close()
	_ = p.Close()
}

// ---- the parent ----

// Apart is a Hypervisor that gives every VM its own process.
type Apart struct {
	cfg Config
	cmd []string
}

var _ vm.Hypervisor = (*Apart)(nil)

// NewApart returns a hypervisor that runs each VM in a process started as
// command; empty is this program with HostArg.
func NewApart(cfg Config, command ...string) (*Apart, error) {
	if len(command) == 0 {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		command = []string{exe, HostArg}
	}
	return &Apart{cfg: cfg, cmd: command}, nil
}

// Create implements vm.Hypervisor. No process is started before Start.
func (a *Apart) Create(ctx context.Context, spec vm.Spec) (vm.Machine, error) {
	if _, err := New(a.cfg).Create(ctx, spec); err != nil { // the same checks
		return nil, err
	}
	spec.DiskKey = bytes.Clone(spec.DiskKey)
	return &apartMachine{a: a, spec: spec, life: newLife(), lns: map[uint32]*procListener{}, done: make(chan struct{})}, nil
}

type apartMachine struct {
	a    *Apart
	spec vm.Spec
	life *life

	mu       sync.Mutex
	child    *child
	lns      map[uint32]*procListener
	done     chan struct{}
	doneOnce sync.Once
	stopOnce sync.Once
}

// child is one VM process.
type child struct {
	cmd   *exec.Cmd
	job   windows.Handle
	sess  *smux.Session
	ctl   *smux.Stream
	callM sync.Mutex
	lost  atomic.Bool // it ended, and not because it was asked to
	asked atomic.Bool
	gone  chan struct{}
}

// watched marks the child lost before anyone reads the end of its pipe.
type watched struct {
	io.Reader
	io.WriteCloser
	c *child
}

func (w watched) Read(p []byte) (int, error) {
	n, err := w.Reader.Read(p)
	if err != nil && !w.c.asked.Load() {
		w.c.lost.Store(true)
	}
	return n, err
}

func (a *Apart) spawn() (*child, error) {
	c := &child{cmd: exec.Command(a.cmd[0], a.cmd[1:]...), gone: make(chan struct{})}
	c.cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW, HideWindow: true}
	in, err := c.cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := c.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	// The job ends the VM with this program, however this program ends.
	if c.job, err = windows.CreateJobObject(nil, nil); err != nil {
		return nil, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(c.job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(c.job)
		return nil, err
	}
	if err := c.cmd.Start(); err != nil {
		_ = windows.CloseHandle(c.job)
		return nil, err
	}
	if h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(c.cmd.Process.Pid)); err == nil {
		err = windows.AssignProcessToJobObject(c.job, h)
		_ = windows.CloseHandle(h)
		if err != nil {
			c.kill()
			_ = c.cmd.Wait()
			return nil, err
		}
	}
	if c.sess, err = smux.Client(watched{out, in, c}, procMux()); err == nil {
		c.ctl, err = c.sess.OpenStream()
	}
	if err != nil {
		c.kill()
		_ = c.cmd.Wait()
		return nil, err
	}
	return c, nil
}

func (c *child) kill() {
	_ = c.cmd.Process.Kill()
	_ = windows.CloseHandle(c.job)
}

func (c *child) call(q procCall) error {
	c.callM.Lock()
	defer c.callM.Unlock()
	if err := writeLine(c.ctl, q); err != nil {
		return fmt.Errorf("whp: the VM's process ended: %w", vm.ErrReset)
	}
	var r procReply
	if err := readLine(c.ctl, &r); err != nil {
		return fmt.Errorf("whp: the VM's process ended: %w", vm.ErrReset)
	}
	return r.err()
}

// end closes everything and waits until the process is gone.
func (c *child) end() {
	_ = c.sess.Close()
	c.kill()
	_ = c.cmd.Wait()
}

func (m *apartMachine) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("whp: start: nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("whp: start: %w", err)
	}
	if err := m.life.beginStart(); err != nil {
		return err
	}
	c, err := m.a.spawn()
	if err == nil {
		m.mu.Lock()
		m.child = c
		var ports []uint32
		for p := range m.lns {
			ports = append(ports, p)
		}
		m.mu.Unlock()
		// A withdrawn start, or Stop meanwhile, ends the process, and with it
		// whatever is being waited for.
		stop := context.AfterFunc(ctx, c.kill)
		err = c.call(procCall{Op: "create", Conf: &m.a.cfg, Spec: &m.spec})
		for _, p := range ports {
			if err == nil {
				err = c.call(procCall{Op: "listen", Port: p})
			}
		}
		go m.accept(c)
		if err == nil {
			err = c.call(procCall{Op: "start"})
		}
		if !stop() && err == nil {
			err = ctx.Err()
		}
	}
	if err == nil {
		err = m.life.markRunning()
	}
	// The VM host has the key, or the start failed: no copy stays here.
	clear(m.spec.DiskKey)
	if err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("whp: start: %w", ctx.Err())
		}
		m.mu.Lock()
		mine := m.child == c && c != nil
		if mine {
			m.child = nil
		}
		m.mu.Unlock()
		if mine {
			c.end()
		}
		m.life.failStart()
		return err
	}
	go func() {
		<-c.gone
		if !m.life.stopping() { // it ended by itself
			m.finish(c)
		}
	}()
	return nil
}

// accept takes the connections the guest opens, until the child is gone.
func (m *apartMachine) accept(c *child) {
	defer close(c.gone)
	for {
		st, err := c.sess.AcceptStream()
		if err != nil {
			return
		}
		go func() {
			var h procHello
			if err := readLine(st, &h); err != nil {
				_ = st.Close()
				return
			}
			m.mu.Lock()
			ln := m.lns[h.Port]
			m.mu.Unlock()
			if ln == nil || !ln.offer(&procConn{st: st, lost: c.lost.Load}) {
				_ = st.Close()
			}
		}()
	}
}

func (m *apartMachine) finish(c *child) {
	m.life.finish()
	m.doneOnce.Do(func() {
		clear(m.spec.DiskKey)
		if c != nil {
			c.end()
		}
		m.mu.Lock()
		m.child = nil
		var lns []*procListener
		for _, l := range m.lns {
			lns = append(lns, l)
		}
		m.mu.Unlock()
		for _, l := range lns {
			_ = l.Close()
		}
		close(m.done)
	})
}

func (m *apartMachine) Stop(ctx context.Context) error {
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
	c := m.child
	m.mu.Unlock()
	if c != nil {
		c.asked.Store(true)
		answered := make(chan struct{})
		go func() { _ = c.call(procCall{Op: "stop"}); close(answered) }()
		t := time.NewTimer(vm.StopGrace + 2*time.Second) // the child keeps the grace itself
		select {
		case <-answered:
		case <-ctx.Done():
		case <-t.C:
		}
		t.Stop()
	}
	m.finish(c)
	return nil
}

// Crash ends the VM's process at once. Done closes and connections reset.
func (m *apartMachine) Crash() error {
	m.mu.Lock()
	c := m.child
	m.mu.Unlock()
	if c == nil || m.life.State() != vm.Running {
		return fmt.Errorf("whp: crash: %w", vm.ErrNotRunning)
	}
	c.lost.Store(true)
	m.finish(c)
	return nil
}

func (m *apartMachine) State() vm.State       { return m.life.State() }
func (m *apartMachine) Done() <-chan struct{} { return m.done }

func (m *apartMachine) Dial(ctx context.Context, port uint32) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("whp: dial: nil context")
	}
	fail := func(err error) (net.Conn, error) { return nil, fmt.Errorf("whp: dial %d: %w", port, err) }
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if m.life.done() {
		return fail(vm.ErrDone)
	}
	m.mu.Lock()
	c := m.child
	m.mu.Unlock()
	if c == nil || m.life.State() != vm.Running {
		return fail(vm.ErrNotRunning)
	}
	st, err := c.sess.OpenStream()
	if err != nil {
		return fail(vm.ErrReset)
	}
	wait := dialAttempt
	if t, ok := ctx.Deadline(); ok {
		wait = min(wait, time.Until(t))
	}
	stop := context.AfterFunc(ctx, func() { _ = st.Close() })
	err = writeLine(st, procHello{Port: port, Wait: wait})
	var r procReply
	if err == nil {
		err = readLine(st, &r)
	}
	switch {
	case !stop() || ctx.Err() != nil:
		err = ctx.Err()
	case err != nil:
		err = vm.ErrReset
	default:
		err = r.err()
	}
	if err != nil {
		_ = st.Close()
		if r.Code != "" && ctx.Err() == nil {
			return nil, err // it already says what was dialed
		}
		return fail(err)
	}
	return &procConn{st: st, lost: c.lost.Load}, nil
}

func (m *apartMachine) Listen(port uint32) (net.Listener, error) {
	if m.life.done() {
		return nil, fmt.Errorf("whp: listen %d: %w", port, vm.ErrDone)
	}
	m.mu.Lock()
	if m.lns[port] != nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("whp: listen %d: %w", port, vm.ErrPortInUse)
	}
	l := &procListener{port: port, in: make(chan *procConn, maxBacklog), shut: make(chan struct{})}
	l.forget = func() {
		m.mu.Lock()
		delete(m.lns, port)
		c := m.child
		m.mu.Unlock()
		if c != nil && m.life.State() == vm.Running {
			_ = c.call(procCall{Op: "unlisten", Port: port})
		}
	}
	m.lns[port] = l
	c := m.child
	m.mu.Unlock()
	if c != nil && m.life.State() == vm.Running {
		if err := c.call(procCall{Op: "listen", Port: port}); err != nil {
			_ = l.Close()
			return nil, err
		}
	}
	return l, nil
}

type procListener struct {
	port   uint32
	in     chan *procConn
	shut   chan struct{}
	once   sync.Once
	forget func()
}

func (l *procListener) offer(c *procConn) bool {
	select {
	case <-l.shut:
		return false
	default:
	}
	select {
	case l.in <- c:
		return true
	default:
		return false
	}
}

func (l *procListener) Accept() (net.Conn, error) {
	select {
	case <-l.shut:
		return nil, net.ErrClosed
	case c := <-l.in:
		return c, nil
	}
}

func (l *procListener) Close() error {
	err := net.ErrClosed
	l.once.Do(func() {
		err = nil
		close(l.shut)
		l.forget()
		for {
			select {
			case c := <-l.in:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return err
}

func (l *procListener) Addr() net.Addr { return addr{hostCID, l.port} }
