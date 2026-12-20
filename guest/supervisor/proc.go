package supervisor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// proc is one supervised daemon.
type proc struct {
	plugin      string
	name        string
	path        string
	args        []string
	env         []string
	workDir     string
	intLn       net.Listener
	root        func() string
	controlPath string
	channels    map[string]string
	proxyLn     net.Listener
	proxyURL    string
	proxyTaken  bool
	logs        *ring
	base        time.Duration
	max         time.Duration
	killWait    time.Duration
	listenWait  time.Duration
	now         func() time.Time
	sleepFn     func(context.Context, time.Duration) error
	deliver     func([]byte)

	connectWG sync.WaitGroup
	cancel    context.CancelFunc
	done      chan struct{}

	mu       sync.Mutex
	ctrl     net.Conn
	closed   bool
	pid      int
	running  bool
	restarts int
	since    time.Time
	lastExit string
	writeMu  sync.Mutex
}

func (p *proc) loop(ctx context.Context) {
	p.connectWG.Add(1)
	go p.connect(ctx)
	defer func() {
		p.closeControl()
		p.connectWG.Wait()
	}()

	delay := p.base
	for {
		if ctx.Err() != nil {
			return
		}
		started := p.now()
		err := p.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		ran := p.now().Sub(started)
		if ran >= p.max {
			delay = p.base
		}
		p.mu.Lock()
		p.restarts++
		if err != nil && p.lastExit == "" {
			p.lastExit = err.Error()
		}
		p.mu.Unlock()
		if sleepErr := p.sleepFn(ctx, delay); sleepErr != nil {
			return
		}
		delay = nextBackoff(delay, p.max)
	}
}

// runOnce starts the binary, captures its output, and waits for it to exit.
// When ctx is cancelled the process group is signalled. A start error is
// returned without a process.
func (p *proc) runOnce(ctx context.Context) error {
	cmd := exec.Command(p.path, p.args...)
	cmd.Env = p.env
	if p.workDir != "" {
		cmd.Dir = p.workDir
	}
	prepareCmd(cmd)
	if p.root != nil {
		enterRoot(cmd, p.root())
	}
	p.clearSockets()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		stdout.Close()
		stderr.Close()
		p.mu.Lock()
		p.running = false
		p.pid = 0
		p.lastExit = err.Error()
		p.mu.Unlock()
		return err
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		p.capture(stdout, "stdout")
	}()
	go func() {
		defer wg.Done()
		p.capture(stderr, "stderr")
	}()

	pid := cmd.Process.Pid
	p.mu.Lock()
	p.pid = pid
	p.running = true
	p.since = p.now()
	p.mu.Unlock()

	waitErr := waitCmd(ctx, cmd, pid, p.killWait)
	wg.Wait()

	p.mu.Lock()
	p.running = false
	p.pid = 0
	if waitErr != nil {
		p.lastExit = waitErr.Error()
	} else {
		p.lastExit = "exited 0"
	}
	exit, since := p.lastExit, p.since
	p.mu.Unlock()
	if ctx.Err() == nil {
		// The daemon exited on its own: say so in its log, with the time
		// (in the line's Time), how long it ran and its peak memory, so
		// a crash leaves something to match against the audit log.
		text := fmt.Sprintf("[supervisor] %s exited (%s) after %s", p.name, exit, p.now().Sub(since).Round(time.Second))
		if mem := peakMemory(cmd.ProcessState); mem > 0 {
			text += fmt.Sprintf(", peak memory %d MB", mem>>20)
		}
		p.logs.add(LogLine{Stream: "supervisor", Text: text + "; restarting", Time: p.now()})
	}
	return waitErr
}

func waitCmd(ctx context.Context, cmd *exec.Cmd, pid int, killWait time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		_ = signalPID(pid, syscall.SIGTERM)
		timer := time.NewTimer(killWait)
		defer timer.Stop()
		select {
		case err := <-done:
			return err
		case <-timer.C:
			_ = signalPID(pid, syscall.SIGKILL)
			return <-done
		}
	}
}

func (p *proc) capture(r io.Reader, stream string) {
	br := bufio.NewReaderSize(r, 32<<10)
	for {
		line, err := readCappedLine(br, MaxLogLine)
		if err == nil {
			p.logs.add(LogLine{Stream: stream, Text: line, Time: p.now()})
			continue
		}
		if line != "" {
			p.logs.add(LogLine{Stream: stream, Text: line, Time: p.now()})
		}
		return
	}
}

func (p *proc) clearChannelSockets() {
	for _, path := range p.channels {
		_ = removeSock(path)
	}
}

func (p *proc) clearSockets() {
	_ = removeSock(p.controlPath)
	p.clearChannelSockets()
}

func (p *proc) status() DaemonStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	return DaemonStatus{
		Plugin:   p.plugin,
		Name:     p.name,
		PID:      p.pid,
		Running:  p.running,
		Restarts: p.restarts,
		Since:    p.since,
		LastExit: p.lastExit,
	}
}

// readCappedLine reads one line, keeping at most max bytes of it.
// A returned nil error means the line ended with a newline.
// io.EOF with a non-empty line is a last line that had no newline.
func readCappedLine(r *bufio.Reader, max int) (string, error) {
	if max < 0 {
		max = 0
	}
	var b []byte
	for {
		frag, err := r.ReadSlice('\n')
		piece := frag
		nl := false
		if len(piece) > 0 && piece[len(piece)-1] == '\n' {
			nl = true
			piece = piece[:len(piece)-1]
			if len(piece) > 0 && piece[len(piece)-1] == '\r' {
				piece = piece[:len(piece)-1]
			}
		}
		if len(b) < max && len(piece) > 0 {
			room := max - len(b)
			if len(piece) > room {
				piece = piece[:room]
			}
			b = append(b, piece...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if nl {
			return string(b), nil
		}
		if err != nil {
			return string(b), err
		}
		return string(b), errors.New("supervisor: short log read")
	}
}
