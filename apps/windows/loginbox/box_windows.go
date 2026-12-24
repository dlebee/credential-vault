//go:build windows

// Package loginbox is the throwaway browser on Windows: a short-lived VM with
// only a browser, for signing in away from the person's own.
//
// Its VM runs in the service, as a vault's does (whp.StartBox). Its window is
// in the person's app (Show): pictures go one way over the app's pipe, keys
// and the pointer the other. The image is the one the Intel Mac app uses.
package loginbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/apps/windows/whp"
	port "github.com/dlebee/credential-vault/core/ports/loginbox"
)

// Limit is how long one browser may stay open.
const Limit = 15 * time.Minute

// Config is what a Box needs.
type Config struct {
	// Dirs are where the image may be; the first that has it is used.
	Dirs []string
	// Window opens the browser's window in front of the person. The first
	// events it sends are its scale and its size.
	Window func(ctx context.Context, title string) (io.ReadWriteCloser, error)
	// Log is a file for what the guest says as it starts; empty is none.
	Log string
	// VM is the command that runs the VM; empty is this program.
	VM []string
}

// Box is core/ports/loginbox.Box.
type Box struct {
	cfg Config

	open sync.Mutex // one Open at a time
	mu   sync.Mutex
	cur  *session
}

var _ port.Box = (*Box)(nil)

// New makes a Box. Nothing starts until it is opened.
func New(cfg Config) *Box { return &Box{cfg: cfg} }

func (b *Box) dir() string {
next:
	for _, d := range b.cfg.Dirs {
		for _, f := range []string{"Image", "initramfs.gz", "disk.img"} {
			if st, err := os.Stat(filepath.Join(d, f)); err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
				continue next
			}
		}
		return d
	}
	return ""
}

// Available reports whether an image is there.
func (b *Box) Available() bool { return b.dir() != "" }

// Open shows req.URL with its code on top.
func (b *Box) Open(req port.Request, closed func()) error {
	if err := req.Validate(); err != nil {
		return err
	}
	return b.start(cmdline(req), req.Title, nil, closed)
}

// OpenToken shows req.URL with a field for the token made there.
func (b *Box) OpenToken(req port.TokenRequest, sealed func([]byte) error, closed func()) error {
	if err := req.Validate(); err != nil {
		return err
	}
	if sealed == nil {
		return errors.New("loginbox: nowhere to send the token")
	}
	return b.start(tokenCmdline(req), req.Title, sealed, closed)
}

// Close closes the open browser, if any.
func (b *Box) Close() {
	b.mu.Lock()
	s := b.cur
	b.mu.Unlock()
	if s != nil {
		s.finish()
	}
}

// The request is valid: it has no spaces or quotes.
func cmdline(r port.Request) string {
	s := "console=hvc0 quiet cvmode=device cvurl=" + r.URL
	if r.Code != "" {
		s += " cvcode=" + r.Code
	}
	return s
}

func tokenCmdline(r port.TokenRequest) string {
	return "console=hvc0 quiet cvmode=token cvurl=" + r.URL + " cvkey=" + r.Key + " cvlabel=" + strings.ReplaceAll(r.Label, " ", "_")
}

type session struct {
	win    io.ReadWriteCloser
	vm     *whp.Box
	sealed func([]byte) error
	closed func()
	timer  *time.Timer
	once   sync.Once
}

// maxScreen is the most pixels a browser draws: 4K.
const maxScreen = 3840 * 2160

func (b *Box) start(line, title string, sealed func([]byte) error, closed func()) error {
	b.open.Lock()
	defer b.open.Unlock()
	b.Close()
	dir := b.dir()
	if dir == "" {
		return port.ErrUnavailable
	}
	if title == "" {
		title = "Sign in"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	win, err := b.cfg.Window(ctx, title+" (throwaway browser)")
	if err != nil {
		return err
	}
	conf := whp.BoxConf{Dir: dir, Cmdline: line, Log: b.cfg.Log}
	late := time.AfterFunc(10*time.Second, func() { _ = win.Close() })
	for conf.W == 0 {
		e, err := whp.ReadEvent(win)
		if err != nil {
			_ = win.Close()
			return errors.New("its window did not open")
		}
		switch e.Kind {
		case whp.EventScale:
			if e.A == 1 {
				conf.Cmdline += " cvscale=1"
			}
		case whp.EventSize:
			if e.A < 64 || e.B < 64 || uint64(e.A)*uint64(e.B) > maxScreen {
				e.A, e.B = 1000, 680
			}
			conf.W, conf.H = int(e.A), int(e.B)
		}
	}
	late.Stop()
	vm, err := whp.StartBox(conf, b.cfg.VM...)
	if err != nil {
		_ = win.Close()
		return err
	}
	s := &session{win: win, vm: vm, sealed: sealed}
	s.closed = func() {
		b.mu.Lock()
		if b.cur == s {
			b.cur = nil
		}
		b.mu.Unlock()
		if closed != nil {
			closed()
		}
	}
	s.timer = time.AfterFunc(Limit, s.finish)
	b.mu.Lock()
	b.cur = s
	b.mu.Unlock()
	go func() { _, _ = io.Copy(win, vm); s.finish() }()
	go func() { _, _ = io.Copy(vm, win); s.finish() }()
	go func() {
		for {
			c, err := vm.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return nil
}

func (s *session) finish() {
	s.once.Do(func() {
		s.timer.Stop()
		_ = s.win.Close()
		s.vm.Close()
		s.closed()
	})
}

// serve answers the browser's helper: Cancel closes the box, and in token mode
// the sealed token goes to the vault.
func (s *session) serve(c net.Conn) {
	defer c.Close()
	late := time.AfterFunc(10*time.Second, func() { _ = c.Close() })
	line, err := bufio.NewReader(io.LimitReader(c, 64<<10)).ReadBytes('\n')
	late.Stop()
	if err != nil {
		return
	}
	say := func(t string) { _, _ = c.Write([]byte(t + "\n")) }
	var m struct {
		Cancel bool `json:"cancel"`
	}
	switch {
	case json.Unmarshal(line, &m) != nil:
		say("error not understood")
	case m.Cancel:
		say("ok")
		go s.finish()
	case s.sealed == nil:
		say("error this box does not take tokens")
	default:
		if err := s.sealed(bytes.TrimSpace(line)); err != nil {
			log.Printf("throwaway browser: the vault refused the token")
			say("error the vault did not take it")
			return
		}
		say("ok")
	}
}
