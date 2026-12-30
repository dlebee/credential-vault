package onepassword

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// sessionRuns is the most runs of op in one session: the accounts, the items,
// one item and one file of it. holder has an output for each.
const sessionRuns = 4

// holder is the leader of a session. Only what it starts is in the session, so
// it starts op. It reads a program and its arguments from its standard input,
// one a line up to an empty one, and writes the exit status to its standard
// output; nothing it reads becomes part of a script. Descriptor 3 is the
// terminal, and 4 to 7 are the outputs of the runs, so nothing one run leaves
// behind can write into the next one's. op gets none of the others.
//
// Its input ends and its terminal hangs up when the app is gone, however that
// happened, and writing a status may fail first. It then kills its whole
// group, also what ignores a hang-up. op runs in the background only because a trap waits for a foreground program.
const holder = `IFS=
trap 'kill -9 0' HUP PIPE
while :; do
	set --
	while :; do
		read -r a || break 2
		[ "$a" ] || break
		set -- "$@" "$a"
	done
	"$@" </dev/null >&4 3>&- 4>&- 5>&- 6>&- 7>&- &
	wait $!
	echo $?
	exec 4>&5 5>&6 6>&7 7>/dev/null
done
kill -9 0`

// session is one terminal session. 1Password ties what the person allows op to
// it, so it is for one pick, and only that pick has it. One goroutine uses it.
type session struct {
	cmd      *exec.Cmd
	master   *os.File
	requests *os.File
	status   *os.File
	lines    *bufio.Reader // of status
	outputs  []*os.File    // of the runs to come
}

// inSession returns a Bridge's start: the session starts with the first run.
// find names the program, and checks it, before each run.
func inSession(find func(context.Context) (string, error)) func(context.Context) (runner, func()) {
	return func(ctx context.Context) (runner, func()) {
		var s *session
		ended := false
		run := func(rctx context.Context, args []string, max int) ([]byte, error) {
			if ended {
				return nil, errors.New("the session has ended")
			}
			path, err := find(rctx)
			if err != nil {
				return nil, err
			}
			if s == nil {
				if s, err = startSession(ctx, opEnv()); err != nil {
					return nil, err
				}
			}
			return s.run(rctx, path, args, max)
		}
		return run, func() {
			ended = true
			if s != nil {
				s.close()
				s = nil
			}
		}
	}
}

// startSession starts a holder. The end of ctx kills it with all it started;
// close must be called too.
func startSession(ctx context.Context, env []string) (_ *session, err error) {
	s := &session{}
	var theirs []*os.File
	defer func() {
		for _, f := range theirs {
			f.Close()
		}
		if err != nil {
			s.closeFiles()
		}
	}()
	pipe := func() (r, w *os.File) {
		if err == nil {
			r, w, err = os.Pipe()
		}
		return r, w
	}
	requests, w := pipe()
	s.requests = w
	r, status := pipe()
	s.status = r
	theirs = append(theirs, requests, status)
	var outs []*os.File
	for range sessionRuns {
		r, w := pipe()
		s.outputs, outs = append(s.outputs, r), append(outs, w)
	}
	theirs = append(theirs, outs...)
	if err != nil {
		return nil, err
	}
	master, slave, err := openTerminal()
	if err != nil {
		return nil, err
	}
	s.master = master
	theirs = append(theirs, slave)
	s.lines = bufio.NewReader(s.status)

	s.cmd = exec.CommandContext(ctx, "/bin/sh", "-c", holder)
	s.cmd.Env = env
	s.cmd.Dir = "/"
	s.cmd.Stdin = requests
	s.cmd.Stdout = status
	s.cmd.Stderr = opErrors
	s.cmd.ExtraFiles = append([]*os.File{slave}, outs...)
	s.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
	s.cmd.Cancel = s.kill
	s.cmd.WaitDelay = time.Second
	if err := s.cmd.Start(); err != nil {
		return nil, err
	}
	// What op writes to the terminal is thrown away, so that op never waits
	// for a reader.
	go func() { _, _ = io.Copy(io.Discard, master) }()
	return s, nil
}

// kill ends the holder and what it started. It must not be called after
// close: the process ID can be another's then.
func (s *session) kill() error { return syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL) }

// close ends the session. What op left in its process group goes too: it could
// still use the approval.
func (s *session) close() {
	_ = s.kill()
	s.closeFiles()
	_ = s.cmd.Wait()
}

func (s *session) closeFiles() {
	for _, f := range append([]*os.File{s.master, s.requests, s.status}, s.outputs...) {
		if f != nil {
			f.Close()
		}
	}
}

// run runs path in the session. The output, at most max+1 bytes, comes through
// a pipe of its own, not the terminal. When ctx ends the session does too.
func (s *session) run(ctx context.Context, path string, args []string, max int) ([]byte, error) {
	if len(s.outputs) == 0 {
		return nil, errors.New("too many runs in a session")
	}
	request := ""
	for _, a := range append([]string{path}, args...) {
		if a == "" || strings.ContainsAny(a, "\n\x00") {
			return nil, errors.New("not an argument the session can take")
		}
		request += a + "\n"
	}
	killed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = s.kill(); close(killed) })
	defer func() {
		if !stop() {
			<-killed // not after close
		}
	}()
	// Nobody types on the terminal: should op ask something there, an account
	// or a password, the first question reads the end of the input (^D)
	// instead of waiting. Another one would wait until ctx ends.
	if _, err := s.master.Write([]byte{4}); err != nil {
		return nil, err
	}
	if _, err := s.requests.WriteString(request + "\n"); err != nil {
		return nil, err
	}
	r := s.outputs[0]
	s.outputs = s.outputs[1:]
	out := &fixedOutput{buf: make([]byte, max+1)}
	read := make(chan struct{})
	go func() {
		_, _ = out.ReadFrom(r)
		r.Close() // op with more to say gets a broken pipe
		close(read)
	}()
	status, err := s.lines.ReadString('\n')
	// A process op leaves behind can hold the pipe open: it is not read
	// longer than this after op ended.
	_ = r.SetReadDeadline(time.Now().Add(time.Second))
	<-read
	if err == nil && status != "0\n" && out.n < len(out.buf) {
		err = errors.New("op failed")
	}
	return out.buf[:out.n], err
}
