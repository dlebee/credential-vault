//go:build windows

// Package link connects the app's window, on the person's desktop, to the
// service that holds the vaults.
//
// It is a named pipe. Windows says who is on each end, so neither side takes
// the other's word for it: the service learns the caller's user and program,
// and the window checks that the pipe belongs to the installed service and not
// to a program that took its name.
package link

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// rights to use a pipe: read and write, but not to add a server to it (0x4).
const rights = 0x12019b

var (
	advapi32        = windows.NewLazySystemDLL("advapi32.dll")
	procImpersonate = advapi32.NewProc("ImpersonateNamedPipeClient")
	kernel32        = windows.NewLazySystemDLL("kernel32.dll")
	procClientPID   = kernel32.NewProc("GetNamedPipeClientProcessId")
	procServerPID   = kernel32.NewProc("GetNamedPipeServerProcessId")
)

// Listen opens the pipe name for the users in sids ("IU" is everyone signed in
// at this PC). It fails when another program already has the name.
func Listen(name string, sids ...string) (net.Listener, error) {
	me, err := user(windows.GetCurrentProcessToken())
	if err != nil {
		return nil, err
	}
	sddl := "D:P(D;;GA;;;NU)(A;;GA;;;SY)"
	for _, s := range sids {
		if s != me.String() {
			sddl += fmt.Sprintf("(A;;0x%x;;;%s)", rights, s)
		}
	}
	sddl += "(A;;GA;;;" + me.String() + ")"
	return winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: sddl, InputBufferSize: 64 << 10, OutputBufferSize: 64 << 10})
}

func user(t windows.Token) (*windows.SID, error) {
	u, err := t.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return u.User.Sid, nil
}

func handle(c net.Conn) (windows.Handle, error) {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return 0, errors.New("link: not a pipe")
	}
	return windows.Handle(f.Fd()), nil
}

// Caller is the program at the other end of a pipe, as Windows reports it.
type Caller struct {
	SID *windows.SID
	// Home is the person's profile folder.
	Home string
	// Exe is the program's file.
	Exe string
	tok windows.Token
}

// Who asks Windows about the client of c. Something must have been read from c
// first.
func Who(c net.Conn) (*Caller, error) {
	h, err := handle(c)
	if err != nil {
		return nil, err
	}
	var out Caller
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if ok, _, e := procImpersonate.Call(uintptr(h)); ok == 0 {
		return nil, fmt.Errorf("link: caller: %w", e)
	}
	var t windows.Token
	err = windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE|windows.TOKEN_IMPERSONATE, true, &t)
	// Still as the caller: the service's own account may not look at the
	// person's programs.
	exe, exeErr := image(h, procClientPID)
	revert()
	if err != nil {
		return nil, fmt.Errorf("link: caller: %w", err)
	}
	defer t.Close()
	if out.SID, err = user(t); err != nil {
		return nil, fmt.Errorf("link: caller: %w", err)
	}
	if out.SID, err = out.SID.Copy(); err != nil {
		return nil, err
	}
	if err := windows.DuplicateTokenEx(t, windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &out.tok); err != nil {
		return nil, fmt.Errorf("link: caller: %w", err)
	}
	if out.Home, err = out.tok.GetUserProfileDirectory(); err != nil {
		out.Close()
		return nil, fmt.Errorf("link: caller's folder: %w", err)
	}
	if exeErr != nil {
		out.Close()
		return nil, exeErr
	}
	out.Exe = exe
	return &out, nil
}

// revert ends an impersonation. Carrying on as somebody else is not an option.
func revert() {
	if err := windows.RevertToSelf(); err != nil {
		fmt.Fprintln(os.Stderr, "link: RevertToSelf:", err)
		os.Exit(3)
	}
}

// Do runs f with the caller's rights. f must do its work on this goroutine.
func (c *Caller) Do(f func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.SetThreadToken(nil, c.tok); err != nil {
		return fmt.Errorf("link: act as the person: %w", err)
	}
	defer revert()
	return f()
}

// Close forgets the caller's rights.
func (c *Caller) Close() {
	if c.tok != 0 {
		_ = c.tok.Close()
		c.tok = 0
	}
}

func image(pipe windows.Handle, ask *windows.LazyProc) (string, error) {
	var pid uint32
	if ok, _, e := ask.Call(uintptr(pipe), uintptr(unsafe.Pointer(&pid))); ok == 0 {
		return "", fmt.Errorf("link: the other program: %w", e)
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", fmt.Errorf("link: the other program: %w", err)
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1<<15)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", fmt.Errorf("link: the other program: %w", err)
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// SameFile reports whether two paths name one program file.
func SameFile(a, b string) bool {
	if strings.EqualFold(filepath.Clean(a), filepath.Clean(b)) {
		return true
	}
	x, err := os.Stat(a)
	if err != nil {
		return false
	}
	y, err := os.Stat(b)
	return err == nil && os.SameFile(x, y)
}

// Dial opens the pipe name. The server may act as the caller, which is why
// check has to be sure of it first; nil trusts whoever answers (tests).
func Dial(ctx context.Context, name string, check func(net.Conn) error) (net.Conn, error) {
	c, err := winio.DialPipeAccessImpLevel(ctx, name, windows.GENERIC_READ|windows.GENERIC_WRITE, winio.PipeImpLevelImpersonation)
	if err != nil {
		return nil, err
	}
	if check != nil {
		// Nothing is written before this: a server cannot act as a client it
		// has read nothing from.
		if err := check(c); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	return c, nil
}

func serverPID(c net.Conn) (uint32, error) {
	h, err := handle(c)
	if err != nil {
		return 0, err
	}
	var pid uint32
	if ok, _, e := procServerPID.Call(uintptr(h), uintptr(unsafe.Pointer(&pid))); ok == 0 {
		return 0, fmt.Errorf("link: the server: %w", e)
	}
	return pid, nil
}

// servicePID asks Windows which process runs the service name now.
func servicePID(name string) (uint32, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(m)
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	s, err := windows.OpenService(m, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(s)
	var st windows.SERVICE_STATUS_PROCESS
	var need uint32
	if err := windows.QueryServiceStatusEx(s, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&st)), uint32(unsafe.Sizeof(st)), &need); err != nil {
		return 0, err
	}
	if svc.State(st.CurrentState) != svc.Running {
		return 0, errors.New("the service is not running")
	}
	return st.ProcessId, nil
}

// FromService is a check for Dial: the server is the Windows service name.
func FromService(name string) func(net.Conn) error {
	return func(c net.Conn) error {
		pid, err := serverPID(c)
		if err != nil {
			return err
		}
		want, err := servicePID(name)
		if err != nil {
			return fmt.Errorf("link: service %s: %w", name, err)
		}
		if pid != want {
			return errors.New("link: another program answers in the service's place")
		}
		return nil
	}
}
