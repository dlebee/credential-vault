//go:build windows

package whp

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xtaci/smux"

	"github.com/dlebee/credential-vault/apps/windows/whp/nat"
)

// The throwaway browser's VM: like a vault's in a process of its own, with a
// screen, a keyboard, a pointer and the internet, and nothing of a vault. Its
// disk is only read.
//
// The process gets BoxConf as a JSON line on its first stream and answers with
// one. From then on that stream is the screen (see Event and ReadShown). Every
// stream the process opens is a connection the guest made to boxPort.

// BoxArg is the argument that makes the program the browser's VM: main must
// call BoxHost when os.Args[1] is it.
const BoxArg = "vm-box"

// boxPort is where the guest's helper calls: Cancel, and a sealed token.
const boxPort = 7001

// BoxConf is one browser VM.
type BoxConf struct {
	// Dir holds Image, initramfs.gz and disk.img (core/boximage).
	Dir     string `json:"dir"`
	Cmdline string `json:"cmdline"`
	W       int    `json:"w"` // the screen, in pixels
	H       int    `json:"h"`
	// Log is a file for what the guest says while it starts; empty is none.
	Log string `json:"log,omitempty"`
}

// Event is what a person does at the screen, as sent to the VM.
type Event struct {
	Kind byte
	A, B uint32
}

const (
	EventKey     = 'k' // Linux key code, 1 is down
	EventButton  = 'b' // Linux button code, 1 is down
	EventPointer = 'p' // x, y up to MaxPointer
	EventWheel   = 'w' // sideways, up; 120 is one step
	EventSize    = 's' // width, height in pixels
	EventScale   = 'd' // 1 or 2; only before the VM starts
	EventLen     = 9
)

// Bytes is e as sent.
func (e Event) Bytes() []byte {
	return le.AppendUint32(le.AppendUint32([]byte{e.Kind}, e.A), e.B)
}

// ReadEvent reads one event.
func ReadEvent(r io.Reader) (Event, error) {
	var b [EventLen]byte
	_, err := io.ReadFull(r, b[:])
	return Event{b[0], le.Uint32(b[1:]), le.Uint32(b[5:])}, err
}

// Shown is a changed part of the screen: 4 bytes a pixel, blue first.
type Shown struct {
	W, H int
	Area
	Pix []byte
}

// WriteShown writes one part, as ReadShown reads it.
func WriteShown(w io.Writer, s Shown) error {
	b := make([]byte, 0, 24)
	for _, v := range []int{s.W, s.H, s.X, s.Y, s.Area.W, s.Area.H} {
		b = le.AppendUint32(b, uint32(v))
	}
	if _, err := w.Write(b); err != nil {
		return err
	}
	_, err := w.Write(s.Pix)
	return err
}

// ReadShown reads the next part into s, using its Pix again. What it returns
// lies within a screen of a sane size.
func ReadShown(r io.Reader, s *Shown) error {
	var b [24]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return err
	}
	v := func(i int) int { return int(le.Uint32(b[4*i:])) }
	s.W, s.H, s.Area = v(0), v(1), Area{v(2), v(3), v(4), v(5)}
	if s.W > maxSide || s.H > maxSide || !s.within(s.W, s.H) {
		return errors.New("whp: a picture outside its screen")
	}
	n := s.Area.W * s.Area.H * 4
	if cap(s.Pix) < n {
		s.Pix = make([]byte, n)
	}
	s.Pix = s.Pix[:n]
	_, err := io.ReadFull(r, s.Pix)
	return err
}

// ---- the child ----

// unpack takes the ELF kernel out of a gzip bzImage, which starts faster.
func unpack(bz []byte) ([]byte, error) {
	if len(bz) < 0x300 || string(bz[0x202:0x206]) != "HdrS" {
		return nil, errors.New("not a bzImage")
	}
	at, n := (int(bz[0x1f1])+1)*512+int(le.Uint32(bz[0x248:])), int(le.Uint32(bz[0x24c:]))
	if at > len(bz) || n > len(bz)-at {
		return nil, errors.New("bad bzImage payload")
	}
	z, err := gzip.NewReader(bytes.NewReader(bz[at : at+n]))
	if err != nil {
		return nil, err
	}
	z.Multistream(false)
	return io.ReadAll(io.LimitReader(z, 256<<20))
}

type boxVM struct {
	m        *machine
	gpu      *gpu
	keys     *input
	pointer  *input
	nic      *nic
	net      *nat.Net
	ln       *listener
	disk     *os.File
	log      *boundLog
	wheelRem [2]int32
}

const (
	boxMemoryMB = 2048
	boxCPUs     = 2
)

func startBox(c BoxConf) (b *boxVM, err error) {
	if err := Available(); err != nil {
		return nil, err
	}
	b = &boxVM{}
	defer func() {
		if err != nil {
			b.close()
		}
	}()
	var f bootFiles
	if f.bz, err = os.ReadFile(filepath.Join(c.Dir, "Image")); err != nil {
		return nil, err
	}
	if f.elf, err = unpack(f.bz); err != nil {
		return nil, fmt.Errorf("Image: %w", err)
	}
	if f.initrd, err = os.ReadFile(filepath.Join(c.Dir, "initramfs.gz")); err != nil {
		return nil, err
	}
	if b.disk, err = os.Open(filepath.Join(c.Dir, "disk.img")); err != nil {
		return nil, err
	}
	if c.Log != "" {
		if b.log, err = openBoundLog(c.Log, defaultConsoleMax); err != nil {
			return nil, err
		}
	}
	if b.net, err = nat.New(func(frame []byte) {
		if b.nic != nil {
			b.nic.give(frame)
		}
	}); err != nil {
		return nil, err
	}
	b.m, err = start(config{memMB: boxMemoryMB, cpus: boxCPUs, files: f, cmdline: c.Cmdline, disk: b.disk, readOnly: true,
		console: func(p []byte) {
			if b.log != nil {
				_, _ = b.log.Write(p)
			}
		},
		more: func(m *machine) []*device {
			b.gpu, b.keys, b.pointer = newGPU(m, c.W, c.H), newKeyboard(m), newPointer(m)
			b.nic = newNIC(m, nat.GuestMAC, b.net.Take)
			return []*device{b.gpu.dev, b.keys.dev, b.pointer.dev, b.nic.dev}
		}})
	if err != nil {
		return nil, err
	}
	b.ln = newListener(boxPort, func() {})
	b.m.vsock.listen(boxPort, b.ln)
	return b, nil
}

func (b *boxVM) close() {
	if b.m != nil {
		b.m.stop("closed")
		b.m.vsock.end(nil)
		b.m.free()
	}
	if b.net != nil {
		b.net.Close()
	}
	if b.ln != nil {
		_ = b.ln.Close()
	}
	if b.disk != nil {
		_ = b.disk.Close()
	}
	if b.log != nil {
		_ = b.log.Close()
	}
}

func (b *boxVM) do(e Event) {
	switch e.Kind {
	case EventKey:
		if e.A > 0 && e.A < 128 {
			b.keys.send([3]uint32{evKey, e.A, e.B & 1})
		}
	case EventButton:
		if e.A >= 0x110 && e.A <= 0x112 {
			b.pointer.send([3]uint32{evKey, e.A, e.B & 1})
		}
	case EventPointer:
		b.pointer.send([3]uint32{evAbs, 0, min(e.A, MaxPointer)}, [3]uint32{evAbs, 1, min(e.B, MaxPointer)})
	case EventWheel:
		var ev [][3]uint32
		for i, d := range []int32{int32(e.A), int32(e.B)} {
			if d == 0 || d > 1<<16 || d < -1<<16 {
				continue
			}
			whole, fine := []uint32{6, 8}[i], []uint32{12, 11}[i]
			ev = append(ev, [3]uint32{evRel, fine, uint32(d)})
			b.wheelRem[i] += d
			if n := b.wheelRem[i] / 120; n != 0 {
				b.wheelRem[i] -= n * 120
				ev = append(ev, [3]uint32{evRel, whole, uint32(n)})
			}
		}
		if ev != nil {
			b.pointer.send(ev...)
		}
	case EventSize:
		b.gpu.resize(int(e.A), int(e.B))
	}
}

// BoxHost runs the browser's VM for the program that started this one, and
// returns the exit code. It ends with that program, the screen or the VM.
func BoxHost() int {
	sess, err := smux.Server(duplex{os.Stdin, os.Stdout}, procMux())
	if err != nil {
		return 2
	}
	st, err := sess.AcceptStream()
	if err != nil {
		return 2
	}
	var c BoxConf
	if err := readLine(st, &c); err != nil {
		return 2
	}
	b, err := startBox(c)
	if writeLine(st, toReply(err)) != nil || err != nil {
		time.Sleep(50 * time.Millisecond) // the answer goes out first
		return 2
	}
	over := make(chan struct{}, 3)
	go func() { // what the person does
		for {
			e, err := ReadEvent(st)
			if err != nil {
				break
			}
			b.do(e)
		}
		over <- struct{}{}
	}()
	go func() { // what they see. A slow window gets fewer pictures, not old ones
		w := bufio.NewWriterSize(st, 256<<10)
		var pix []byte
		for range b.gpu.wakeUp {
			var s Shown
			s.W, s.H, s.Area, pix = b.gpu.take(pix)
			if s.Area.W == 0 {
				continue
			}
			s.Pix = pix
			if WriteShown(w, s) != nil || w.Flush() != nil {
				break
			}
			time.Sleep(8 * time.Millisecond)
		}
		over <- struct{}{}
	}()
	go func() {
		for {
			v, err := b.ln.Accept()
			if err != nil {
				return
			}
			go func() {
				out, err := sess.OpenStream()
				if err != nil {
					_ = v.Close()
					return
				}
				join(v.(*vconn), &procConn{st: out})
			}()
		}
	}()
	go func() { <-b.m.done; over <- struct{}{} }()
	<-over
	b.close()
	_ = sess.Close()
	return 0
}

// ---- the parent ----

// Box is a running browser VM. Read gives its pictures and Write takes events.
type Box struct {
	c *child
}

// StartBox starts the browser's VM in a process started as command; empty is
// this program with BoxArg.
func StartBox(conf BoxConf, command ...string) (*Box, error) {
	if len(command) == 0 {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		command = []string{exe, BoxArg}
	}
	c, err := (&Apart{cmd: command}).spawn()
	if err != nil {
		return nil, err
	}
	late := time.AfterFunc(bootTimeout, c.kill)
	defer late.Stop()
	var r procReply
	if err = writeLine(c.ctl, conf); err == nil {
		if err = readLine(c.ctl, &r); err == nil {
			err = r.err()
		}
	}
	if err != nil {
		c.end()
		return nil, fmt.Errorf("whp: the browser's VM: %s", strings.TrimPrefix(err.Error(), "whp: "))
	}
	return &Box{c}, nil
}

func (b *Box) Read(p []byte) (int, error)  { return b.c.ctl.Read(p) }
func (b *Box) Write(p []byte) (int, error) { return b.c.ctl.Write(p) }

// Accept waits for a connection from the guest's helper.
func (b *Box) Accept() (net.Conn, error) {
	st, err := b.c.sess.AcceptStream()
	if err != nil {
		return nil, err
	}
	return &procConn{st: st}, nil
}

// Close destroys the VM and waits until it is gone.
func (b *Box) Close() { b.c.end() }
