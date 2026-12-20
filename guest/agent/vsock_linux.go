//go:build linux

package agent

import (
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// listenVsock binds AF_VSOCK with raw syscalls. net.FileListener calls
// getsockname, and this guest kernel returns EAFNOSUPPORT for AF_VSOCK.
// The listening fd and accepted fds are non-blocking and registered with
// the runtime poller through os.File, so Close wakes Accept and Read,
// and deadlines work.
func listenVsock(port uint32) (net.Listener, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("agent: vsock: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: port}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("agent: vsock bind: %w", err)
	}
	if err := unix.Listen(fd, 128); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("agent: vsock listen: %w", err)
	}
	f := os.NewFile(uintptr(fd), "vsock")
	if f == nil {
		unix.Close(fd)
		return nil, fmt.Errorf("agent: vsock: invalid fd")
	}
	return &vsockListener{f: f, port: port}, nil
}

type vsockAddr struct {
	cid  uint32
	port uint32
}

func (a vsockAddr) Network() string { return "vsock" }
func (a vsockAddr) String() string  { return fmt.Sprintf("%d:%d", a.cid, a.port) }

type vsockListener struct {
	f      *os.File
	port   uint32
	closed atomic.Bool
	once   sync.Once
	err    error
}

func (l *vsockListener) Accept() (net.Conn, error) {
	if l.closed.Load() {
		return nil, net.ErrClosed
	}
	rc, err := l.f.SyscallConn()
	if err != nil {
		if l.closed.Load() {
			return nil, net.ErrClosed
		}
		return nil, err
	}
	for {
		var nfd int
		var sysErr error
		err := rc.Read(func(fd uintptr) bool {
			nfd, sysErr = accept4(int(fd))
			if sysErr == unix.EAGAIN || sysErr == unix.EWOULDBLOCK {
				sysErr = nil
				return false
			}
			return true
		})
		if err != nil {
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			return nil, fmt.Errorf("agent: vsock accept: %w", err)
		}
		if sysErr == unix.EINTR || sysErr == unix.ECONNABORTED {
			continue
		}
		if sysErr != nil {
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			return nil, fmt.Errorf("agent: vsock accept: %w", sysErr)
		}
		c, err := newVsockConn(nfd, l.port)
		if err != nil {
			unix.Close(nfd)
			return nil, err
		}
		return c, nil
	}
}

func accept4(fd int) (int, error) {
	nfd, _, errno := unix.Syscall6(unix.SYS_ACCEPT4, uintptr(fd), 0, 0, uintptr(unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK), 0, 0)
	if errno != 0 {
		return -1, errno
	}
	return int(nfd), nil
}

func (l *vsockListener) Close() error {
	l.once.Do(func() {
		l.closed.Store(true)
		l.err = l.f.Close()
	})
	return l.err
}

func (l *vsockListener) Addr() net.Addr { return vsockAddr{port: l.port} }

type vsockConn struct {
	f      *os.File
	local  vsockAddr
	remote vsockAddr
}

func newVsockConn(fd int, localPort uint32) (*vsockConn, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("agent: vsock nonblock: %w", err)
	}
	f := os.NewFile(uintptr(fd), "vsock-conn")
	if f == nil {
		return nil, fmt.Errorf("agent: vsock: invalid conn fd")
	}
	return &vsockConn{
		f:     f,
		local: vsockAddr{port: localPort},
	}, nil
}

func (c *vsockConn) Read(p []byte) (int, error)  { return c.f.Read(p) }
func (c *vsockConn) Write(p []byte) (int, error) { return c.f.Write(p) }
func (c *vsockConn) Close() error                { return c.f.Close() }
func (c *vsockConn) LocalAddr() net.Addr         { return c.local }
func (c *vsockConn) RemoteAddr() net.Addr        { return c.remote }

func (c *vsockConn) SetDeadline(t time.Time) error      { return c.f.SetDeadline(t) }
func (c *vsockConn) SetReadDeadline(t time.Time) error  { return c.f.SetReadDeadline(t) }
func (c *vsockConn) SetWriteDeadline(t time.Time) error { return c.f.SetWriteDeadline(t) }

func (c *vsockConn) CloseWrite() error {
	rc, err := c.f.SyscallConn()
	if err != nil {
		return err
	}
	var shut error
	if err := rc.Control(func(fd uintptr) {
		shut = unix.Shutdown(int(fd), unix.SHUT_WR)
	}); err != nil {
		return err
	}
	return shut
}
