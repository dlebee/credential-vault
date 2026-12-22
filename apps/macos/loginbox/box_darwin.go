//go:build darwin

package loginbox

/*
#cgo CFLAGS: -fobjc-arc -mmacosx-version-min=13.3
#cgo LDFLAGS: -framework Cocoa -framework Virtualization
#include <stdlib.h>
#include "window_darwin.h"
*/
import "C"

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/Code-Hex/vz/v3"
	port "github.com/dlebee/credential-vault/core/ports/loginbox"
)

// Config is what New needs.
type Config struct {
	// Dir holds the image: Image, initramfs.gz and disk.img.
	Dir string
	// Ready, when set, must also hold for the image to count as installed
	// (the app checks its version).
	Ready func() bool
	// MemoryMB is the box's memory. Zero uses 2048.
	MemoryMB uint64
	// Limit closes the box after this long. Zero uses 15 minutes.
	Limit time.Duration
	// Logf receives the box's progress lines. Nil discards them.
	Logf func(format string, args ...any)
}

// Box is the macOS login box.
type Box struct {
	cfg Config

	mu  sync.Mutex
	cur *session
}

var _ port.Box = (*Box)(nil)

type session struct {
	box    *Box
	handle uintptr
	vm     *vz.VirtualMachine
	ln     *vz.VirtioSocketListener
	timer  *time.Timer
	pr, pw *os.File
	null   *os.File
	closed func()
	once   sync.Once
	// sealed takes a token-mode box's sealed message; nil in device mode.
	sealed func([]byte) error
}

// Window size in points. The box's screen follows the window.
const (
	windowW = 1000
	windowH = 680
)

var (
	handlesMu sync.Mutex
	handles   = map[uintptr]*session{}
	nextID    uintptr
)

// New returns a box that boots from cfg.Dir.
func New(cfg Config) *Box {
	if cfg.MemoryMB == 0 {
		cfg.MemoryMB = 2048
	}
	if cfg.Limit == 0 {
		cfg.Limit = 15 * time.Minute
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Box{cfg: cfg}
}

// Available reports whether the image is installed, in the version this
// app uses when Config.Ready checks it.
func (b *Box) Available() bool { return available(b.cfg.Dir, b.cfg.Ready) }

// Open closes any open box and starts a new one on req.URL.
func (b *Box) Open(req port.Request, closed func()) error {
	if err := req.Validate(); err != nil {
		return err
	}
	return b.start(req.Title, func(scale int) string { return cmdline(req, scale) }, nil, closed)
}

// OpenToken closes any open box and starts a token-mode box on req.URL.
func (b *Box) OpenToken(req port.TokenRequest, sealed func([]byte) error, closed func()) error {
	if err := req.Validate(); err != nil {
		return err
	}
	if sealed == nil {
		return errors.New("loginbox: no receiver for the sealed token")
	}
	title := req.Title
	if title == "" {
		title = req.Label
	}
	return b.start(title+" token", func(scale int) string { return tokenCmdline(req, scale) }, sealed, closed)
}

func (b *Box) start(title string, line func(scale int) string, sealed func([]byte) error, closed func()) error {
	if !b.Available() {
		return port.ErrUnavailable
	}
	b.Close()
	if closed == nil {
		closed = func() {}
	}
	scale := int(C.cvbox_backing_scale())
	if scale < 1 {
		scale = 2
	}
	s := &session{box: b, closed: closed, sealed: sealed}
	vm, err := b.machine(line(scale), s)
	if err != nil {
		s.release()
		return err
	}
	s.vm = vm
	if err := vm.Start(); err != nil {
		s.release()
		return fmt.Errorf("loginbox: start: %w", err)
	}
	if devs := vm.SocketDevices(); len(devs) > 0 {
		if ln, err := devs[0].Listen(CancelPort); err == nil {
			s.ln = ln
			go s.serveCancel()
		}
	}
	go s.watch()
	handlesMu.Lock()
	nextID++
	s.handle = nextID
	handles[s.handle] = s
	handlesMu.Unlock()

	if title == "" {
		title = "Sign in"
	}
	title += " (throwaway browser)"
	ct := C.CString(title)
	defer C.free(unsafe.Pointer(ct))
	ptr := machinePointer(vm)
	if ptr == nil || C.cvbox_window_open(ptr, C.double(windowW), C.double(windowH), ct, C.uintptr_t(s.handle)) != 0 {
		s.finish(false)
		return errors.New("loginbox: could not show the box's window")
	}
	s.timer = time.AfterFunc(b.cfg.Limit, func() { s.finish(false) })
	b.mu.Lock()
	b.cur = s
	b.mu.Unlock()
	b.cfg.Logf("loginbox: opened")
	return nil
}

// Close closes the open box, if any.
func (b *Box) Close() {
	b.mu.Lock()
	s := b.cur
	b.mu.Unlock()
	if s != nil {
		s.finish(false)
	}
}

func (b *Box) machine(line string, s *session) (*vz.VirtualMachine, error) {
	dir := b.cfg.Dir
	boot, err := vz.NewLinuxBootLoader(filepath.Join(dir, kernelFile),
		vz.WithInitrd(filepath.Join(dir, initrdFile)), vz.WithCommandLine(line))
	if err != nil {
		return nil, fmt.Errorf("loginbox: boot loader: %w", err)
	}
	cfg, err := vz.NewVirtualMachineConfiguration(boot, 2, b.cfg.MemoryMB*1024*1024)
	if err != nil {
		return nil, fmt.Errorf("loginbox: config: %w", err)
	}

	// The console: progress lines only.
	s.pr, s.pw, err = os.Pipe()
	if err != nil {
		return nil, err
	}
	s.null, err = os.Open(os.DevNull)
	if err != nil {
		return nil, err
	}
	att, err := vz.NewFileHandleSerialPortAttachment(s.null, s.pw)
	if err != nil {
		return nil, err
	}
	con, err := vz.NewVirtioConsoleDeviceSerialPortConfiguration(att)
	if err != nil {
		return nil, err
	}
	cfg.SetSerialPortsVirtualMachineConfiguration([]*vz.VirtioConsoleDeviceSerialPortConfiguration{con})
	go s.readConsole()

	disk, err := vz.NewDiskImageStorageDeviceAttachment(filepath.Join(dir, diskFile), true)
	if err != nil {
		return nil, fmt.Errorf("loginbox: disk: %w", err)
	}
	blk, err := vz.NewVirtioBlockDeviceConfiguration(disk)
	if err != nil {
		return nil, err
	}
	cfg.SetStorageDevicesVirtualMachineConfiguration([]vz.StorageDeviceConfiguration{blk})

	nat, err := vz.NewNATNetworkDeviceAttachment()
	if err != nil {
		return nil, err
	}
	nic, err := vz.NewVirtioNetworkDeviceConfiguration(nat)
	if err != nil {
		return nil, err
	}
	mac, err := vz.NewRandomLocallyAdministeredMACAddress()
	if err != nil {
		return nil, err
	}
	nic.SetMACAddress(mac)
	cfg.SetNetworkDevicesVirtualMachineConfiguration([]*vz.VirtioNetworkDeviceConfiguration{nic})

	gpu, err := vz.NewVirtioGraphicsDeviceConfiguration()
	if err != nil {
		return nil, err
	}
	scan, err := vz.NewVirtioGraphicsScanoutConfiguration(int64(windowW*2), int64(windowH*2))
	if err != nil {
		return nil, err
	}
	gpu.SetScanouts(scan)
	cfg.SetGraphicsDevicesVirtualMachineConfiguration([]vz.GraphicsDeviceConfiguration{gpu})
	kb, err := vz.NewUSBKeyboardConfiguration()
	if err != nil {
		return nil, err
	}
	cfg.SetKeyboardsVirtualMachineConfiguration([]vz.KeyboardConfiguration{kb})
	ptr, err := vz.NewUSBScreenCoordinatePointingDeviceConfiguration()
	if err != nil {
		return nil, err
	}
	cfg.SetPointingDevicesVirtualMachineConfiguration([]vz.PointingDeviceConfiguration{ptr})
	sock, err := vz.NewVirtioSocketDeviceConfiguration()
	if err != nil {
		return nil, err
	}
	cfg.SetSocketDevicesVirtualMachineConfiguration([]vz.SocketDeviceConfiguration{sock})
	ent, err := vz.NewVirtioEntropyDeviceConfiguration()
	if err != nil {
		return nil, err
	}
	cfg.SetEntropyDevicesVirtualMachineConfiguration([]*vz.VirtioEntropyDeviceConfiguration{ent})

	if ok, err := cfg.Validate(); !ok || err != nil {
		return nil, fmt.Errorf("loginbox: config invalid: %v", err)
	}
	vm, err := vz.NewVirtualMachine(cfg)
	if err != nil {
		return nil, fmt.Errorf("loginbox: %w", err)
	}
	return vm, nil
}

// machinePointer is the VZVirtualMachine behind vm. Code-Hex/vz keeps it
// unexported; the window needs it for VZVirtualMachineView. The window
// code checks the object's class before using it.
func machinePointer(vm *vz.VirtualMachine) unsafe.Pointer {
	f := reflect.ValueOf(vm).Elem().FieldByName("pointer")
	if !f.IsValid() || f.Kind() != reflect.Pointer || f.IsNil() {
		return nil
	}
	return *(*unsafe.Pointer)(unsafe.Pointer(f.Pointer()))
}

func (s *session) readConsole() {
	sc := bufio.NewScanner(s.pr)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "[login-box] "); i >= 0 {
			s.box.cfg.Logf("loginbox: %s", line[i+len("[login-box] "):])
		}
	}
}

func (s *session) watch() {
	for st := range s.vm.StateChangedNotify() {
		if st == vz.VirtualMachineStateStopped || st == vz.VirtualMachineStateError {
			s.finish(false)
			return
		}
	}
}

// serveCancel answers the box's helper: {"cancel":true} closes the box;
// in token mode a sealed token goes to s.sealed, whose error the box shows.
// A device-code box refuses tokens.
func (s *session) serveCancel() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			line, err := bufio.NewReader(&limitReader{r: c, n: 64 << 10}).ReadBytes('\n')
			if err != nil {
				return
			}
			var m struct {
				Cancel bool `json:"cancel"`
			}
			if json.Unmarshal(line, &m) != nil {
				_, _ = c.Write([]byte("error not understood\n"))
				return
			}
			if m.Cancel {
				_, _ = c.Write([]byte("ok\n"))
				s.box.cfg.Logf("loginbox: cancelled in the box")
				go s.finish(false)
				return
			}
			if s.sealed == nil {
				_, _ = c.Write([]byte("error this box does not take tokens\n"))
				return
			}
			_ = c.SetDeadline(time.Now().Add(60 * time.Second))
			if err := s.sealed(bytes.TrimSpace(line)); err != nil {
				s.box.cfg.Logf("loginbox: the vault refused the token")
				_, _ = c.Write([]byte("error the vault did not take it\n"))
				return
			}
			s.box.cfg.Logf("loginbox: token sent to the vault")
			_, _ = c.Write([]byte("ok\n"))
		}(conn)
	}
}

// finish closes the session once: stops the VM, closes its window (unless
// the window is what closed), and calls closed.
func (s *session) finish(fromWindow bool) {
	s.once.Do(func() {
		if s.timer != nil {
			s.timer.Stop()
		}
		if s.handle != 0 {
			if !fromWindow {
				C.cvbox_window_close(C.uintptr_t(s.handle))
			}
			handlesMu.Lock()
			delete(handles, s.handle)
			handlesMu.Unlock()
		}
		if s.vm != nil && s.vm.CanStop() {
			_ = s.vm.Stop()
		}
		s.release()
		s.box.mu.Lock()
		if s.box.cur == s {
			s.box.cur = nil
		}
		s.box.mu.Unlock()
		s.box.cfg.Logf("loginbox: closed")
		go s.closed()
	})
}

func (s *session) release() {
	if s.ln != nil {
		_ = s.ln.Close()
	}
	for _, f := range []*os.File{s.pw, s.pr, s.null} {
		if f != nil {
			_ = f.Close()
		}
	}
}

type limitReader struct {
	r net.Conn
	n int
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errors.New("message too long")
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= n
	return n, err
}

//export goLoginBoxWindowClosed
func goLoginBoxWindowClosed(handle C.uintptr_t) {
	handlesMu.Lock()
	s := handles[uintptr(handle)]
	handlesMu.Unlock()
	if s != nil {
		go s.finish(true)
	}
}
