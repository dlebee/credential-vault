package onepassword

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Supported reports whether the app can read from 1Password on this system.
const Supported = true

// opPaths are where 1Password's installer and Homebrew put op. PATH is not
// searched.
var opPaths = []string{"/usr/local/bin/op", "/opt/homebrew/bin/op"}

// opRequirement is op's code signature: 1Password's own Developer ID.
const opRequirement = `identifier "com.1password.op" and anchor apple generic and certificate leaf[subject.OU] = "2BUA8C4S2C"`

// findOp returns the installed op after checking who signed it. The file can
// be swapped after the check by a program running as the person; 1Password
// checks the signature of the op that connects to it too, so such a program
// gets no secret this way; it could give a value of its own (known-risks R23).
func findOp(ctx context.Context) (string, error) {
	found := false
	for _, p := range opPaths {
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		found = true
		if signedAs(ctx, real, opRequirement) {
			return real, nil
		}
	}
	if found {
		return "", errNotTheOp
	}
	return "", errNoOp
}

func signedAs(ctx context.Context, path, requirement string) bool {
	return exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", "-R", "="+requirement, path).Run() == nil
}

// opEnv is all op gets of the app's environment: no OP_ variable, which
// could point it at another account, a service account or a server.
func opEnv() []string {
	env := []string{"PATH=/usr/bin:/bin"}
	for _, k := range []string{"HOME", "USER", "LOGNAME", "TMPDIR", "LANG"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func runOp(ctx context.Context, args []string, max int) ([]byte, error) {
	path, err := findOp(ctx)
	if err != nil {
		return nil, err
	}
	return runInTerminal(ctx, path, args, opEnv(), max)
}

// opErrors gets what op prints about a failure. The app throws it away, since
// it can name items and accounts. Only the manual test sets it.
var opErrors io.Writer

// runInTerminal runs path in a session and a terminal of its own. 1Password
// ties what the person allows op to its terminal, so the approval for this
// run serves no other op, and ends with the terminal. The output, at most
// max+1 bytes, comes through a pipe, not the terminal.
func runInTerminal(ctx context.Context, path string, args, env []string, max int) ([]byte, error) {
	master, slave, err := openTerminal()
	if err != nil {
		return nil, err
	}
	defer master.Close()
	defer slave.Close()
	// Nobody types there: should op ask something on it, an account or a
	// password, the first question reads the end of the input (^D) instead of
	// waiting. Another one would wait until ctx ends.
	if _, err := master.Write([]byte{4}); err != nil {
		return nil, err
	}
	// What op writes to it is thrown away, so that op
	// never waits for a reader.
	go func() { _, _ = io.Copy(io.Discard, master) }()

	out := &fixedOutput{buf: make([]byte, max+1)}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = env
	cmd.Dir = "/"
	cmd.Stdout = out
	cmd.Stderr = opErrors
	cmd.ExtraFiles = []*os.File{slave} // descriptor 3 in op
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	// A process op leaves behind can hold the pipe open: Wait stops
	// reading this long after op ended or ctx did.
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	err = cmd.Wait()
	// What op left in its process group goes too: it could still use the
	// approval.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if out.n == len(out.buf) || errors.Is(err, exec.ErrWaitDelay) {
		// Too long, which the caller refuses; or op itself ended well.
		err = nil
	}
	return out.buf[:out.n], err
}

// fixedOutput collects a command's output in one buffer. A growing one, or
// a copy through another, would leave the secret behind in memory.
type fixedOutput struct {
	buf []byte
	n   int
}

var errFull = errors.New("output is too long")

// ReadFrom is what io.Copy uses, so the pipe is read straight into buf. At
// the end of buf it stops, and op gets a broken pipe.
func (o *fixedOutput) ReadFrom(r io.Reader) (int64, error) {
	n, err := io.ReadFull(r, o.buf[o.n:])
	o.n += n
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return int64(n), nil
	}
	if err == nil {
		err = errFull
	}
	return int64(n), err
}

// Write makes it an io.Writer, for exec. A write would come from a buffer that
// nobody wipes, so none is taken.
func (o *fixedOutput) Write([]byte) (int, error) {
	return 0, errors.New("only ReadFrom is used")
}

// openTerminal opens a new pseudo-terminal. The master is not blocking, so
// closing it ends a read of it even while a process holds the other end.
func openTerminal() (master, slave *os.File, err error) {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			unix.Close(fd)
		}
	}()
	if err = unix.IoctlSetInt(fd, unix.TIOCPTYGRANT, 0); err != nil {
		return nil, nil, err
	}
	if err = unix.IoctlSetInt(fd, unix.TIOCPTYUNLK, 0); err != nil {
		return nil, nil, err
	}
	var name [128]byte
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))); e != 0 {
		return nil, nil, e
	}
	end := bytes.IndexByte(name[:], 0)
	if end < 0 {
		return nil, nil, errors.New("terminal name too long")
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		return nil, nil, err
	}
	slave, err = os.OpenFile(string(name[:end]), os.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	return os.NewFile(uintptr(fd), "/dev/ptmx"), slave, nil
}
