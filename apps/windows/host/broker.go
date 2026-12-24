//go:build windows

package host

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/dlebee/credential-vault/apps/windows/link"
	"github.com/dlebee/credential-vault/apps/windows/place"
)

// PersonArg is the argument that makes the service program one person's side.
const PersonArg = "person"

// Broker answers the service's well-known pipe and starts each person's side.
type Broker struct {
	// Pipe is the well-known name.
	Pipe string
	// Data holds a folder for every person.
	Data string
	// Config is what every person's side gets; Root, SID and Pipe are filled
	// in here.
	Config Config
	// Command starts one person's side; empty is this program with PersonArg.
	Command []string
	// Log gets what the persons' processes print. Nil is this one's.
	Log io.Writer

	mu     sync.Mutex
	people map[string]*person
}

type person struct {
	mu   sync.Mutex
	pipe string
	in   io.Closer
	gone chan struct{}
}

type welcome struct {
	Pipe string `json:"pipe,omitempty"`
	Err  string `json:"err,omitempty"`
}

// Run serves until ctx ends; every vault is then locked. ready is called once
// the pipe takes calls.
func (b *Broker) Run(ctx context.Context, ready func()) error {
	ln, err := link.Listen(b.Pipe, "IU")
	if err != nil {
		return fmt.Errorf("host: %s: %w", b.Pipe, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	ready()
	slots := make(chan struct{}, 32)
	for {
		c, err := ln.Accept()
		if err != nil {
			break
		}
		slots <- struct{}{}
		go func() {
			defer func() { _ = c.Close(); <-slots }()
			b.meet(ctx, c)
		}()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range b.people {
		p.mu.Lock()
		if p.in != nil {
			_ = p.in.Close() // asks it to lock and end
		}
		p.mu.Unlock()
	}
	deadline := time.After(15 * time.Second)
	for _, p := range b.people {
		p.mu.Lock()
		gone := p.gone
		p.mu.Unlock()
		if gone != nil {
			select {
			case <-gone:
			case <-deadline:
			}
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (b *Broker) meet(ctx context.Context, c net.Conn) {
	if greet(c) != nil {
		return
	}
	who, err := link.Who(c)
	if err != nil {
		log.Printf("refused: %v", err)
		return
	}
	defer who.Close()
	var w welcome
	if !link.SameFile(who.Exe, b.Config.App) {
		log.Printf("refused: %s", who.Exe)
		w.Err = "this program is not Credential Vault's window"
	} else if w.Pipe, err = b.person(ctx, who.SID.String()); err != nil {
		log.Printf("start: %v", err)
		w.Err = err.Error()
	}
	_ = c.SetWriteDeadline(time.Now().Add(quick))
	raw, _ := json.Marshal(w)
	if _, err := c.Write(append(raw, '\n')); err == nil {
		_ = c.SetReadDeadline(time.Now().Add(quick))
		_, _ = c.Read(make([]byte, 1)) // until the window has read it
	}
}

// person returns the pipe of sid's side, starting it when it is not running.
func (b *Broker) person(ctx context.Context, sid string) (string, error) {
	b.mu.Lock()
	if b.people == nil {
		b.people = map[string]*person{}
	}
	p := b.people[sid]
	if p == nil {
		p = &person{}
		b.people[sid] = p
	}
	b.mu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gone != nil {
		select {
		case <-p.gone:
		default:
			return p.pipe, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return "", errors.New("the service is stopping")
	}
	cfg := b.Config
	cfg.SID, cfg.Root = sid, place.Person(b.Data, sid)
	random := make([]byte, 16)
	_, _ = rand.Read(random)
	cfg.Pipe = b.Pipe + "-" + hex.EncodeToString(random)
	cmd := b.Command
	if len(cmd) == 0 {
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		cmd = []string{exe, PersonArg}
	}
	return cfg.Pipe, p.start(cmd, cfg, b.Log)
}

func (p *person) start(cmd []string, cfg Config, out io.Writer) error {
	if out == nil {
		out = os.Stderr
	}
	c := exec.Command(cmd[0], cmd[1:]...)
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW, HideWindow: true}
	c.Stderr = out
	in, err := c.StdinPipe()
	if err != nil {
		return err
	}
	said, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	job, err := ownJob()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		_ = windows.CloseHandle(job)
		return err
	}
	gone := make(chan struct{})
	end := func() {
		_ = c.Wait()
		_ = windows.CloseHandle(job) // and any VM it left
		close(gone)
	}
	if err := join(job, c.Process.Pid); err != nil {
		_ = c.Process.Kill()
		end()
		return err
	}
	raw, _ := json.Marshal(cfg)
	if _, err := in.Write(append(raw, '\n')); err != nil {
		_ = c.Process.Kill()
		end()
		return err
	}
	line := make(chan string, 1)
	read := make(chan struct{})
	go func() {
		defer close(read)
		r := bufio.NewReader(said)
		s, _ := r.ReadString('\n')
		line <- s
		_, _ = io.Copy(io.Discard, r)
	}()
	var s string
	select {
	case s = <-line:
	case <-time.After(30 * time.Second):
	}
	var w welcome
	if json.Unmarshal([]byte(s), &w) != nil || w.Err != "" || w.Pipe != cfg.Pipe {
		_ = c.Process.Kill()
		end()
		if w.Err == "" {
			w.Err = "the vault process did not start"
		}
		return errors.New(w.Err)
	}
	p.pipe, p.in, p.gone = cfg.Pipe, in, gone
	go func() { <-read; end() }()
	return nil
}

// ownJob makes a job whose processes end when it is closed.
func ownJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

func join(job windows.Handle, pid int) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.AssignProcessToJobObject(job, h)
}

// Person is the main function of one person's side: its Config comes on
// standard input, which stays open for as long as the service runs.
func Person() int {
	r := bufio.NewReader(os.Stdin)
	line, err := r.ReadBytes('\n')
	var cfg Config
	if err == nil {
		err = json.Unmarshal(line, &cfg)
	}
	say := func(w welcome) {
		b, _ := json.Marshal(w)
		_, _ = os.Stdout.Write(append(b, '\n'))
	}
	if err != nil {
		say(welcome{Err: err.Error()})
		return 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, _ = io.Copy(io.Discard, r); cancel() }()
	started := false
	err = Serve(ctx, cfg, func() { started = true; say(welcome{Pipe: cfg.Pipe}) })
	if err != nil {
		if !started {
			say(welcome{Err: err.Error()})
		}
		log.Printf("ended: %v", err)
		return 1
	}
	return 0
}

// meet asks the service for the caller's own pipe.
func meet(ctx context.Context, name string, check func(net.Conn) error) (string, error) {
	c, err := link.Dial(ctx, name, check)
	if err != nil {
		return "", err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if _, err := c.Write([]byte{hello}); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(io.LimitReader(c, 4096)).ReadBytes('\n')
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("host: the service did not answer: %w", err)
	}
	var w welcome
	if err := json.Unmarshal(line, &w); err != nil {
		return "", err
	}
	if w.Err != "" {
		return "", errors.New(w.Err)
	}
	return w.Pipe, nil
}
