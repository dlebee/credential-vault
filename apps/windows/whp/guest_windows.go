//go:build windows

package whp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// storeUsed publishes a used-ring index after the entry before it is visible.
func storeUsed(ring *byte, idx uint16) {
	p := (*uint32)(unsafe.Pointer(ring)) // flags (0) and idx
	atomic.StoreUint32(p, uint32(idx)<<16)
}

type ioapic struct {
	mu   sync.Mutex
	p    partition
	sel  uint32
	pins [24]uint64
}

func (a *ioapic) raise(pin int) {
	a.mu.Lock()
	e := a.pins[pin]
	a.mu.Unlock()
	if e&(1<<16) == 0 {
		a.p.interrupt(uint32(e&0xff), uint32(e>>56), e&(1<<11) != 0, e>>8&7 == 1)
	}
}
func (a *ioapic) read(off uint64) uint32 {
	a.mu.Lock()
	defer a.mu.Unlock()
	if off == 0 {
		return a.sel
	}
	switch {
	case a.sel == 1:
		return 0x11 | 23<<16
	case a.sel >= 0x10 && a.sel < 0x40:
		return uint32(a.pins[(a.sel-0x10)/2] >> (32 * (a.sel & 1)))
	}
	return 0
}
func (a *ioapic) write(off uint64, v uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if off == 0 {
		a.sel = v & 0xff
	} else if off == 0x10 && a.sel >= 0x10 && a.sel < 0x40 {
		sh := 32 * (a.sel & 1)
		e := &a.pins[(a.sel-0x10)/2]
		*e = *e&^(0xffffffff<<sh) | uint64(v)<<sh
	}
}

type config struct {
	memMB, cpus int
	files       bootFiles
	cmdline     string
	disk        *os.File
	readOnly    bool // the disk
	more        func(*machine) []*device
	console     func([]byte)
}

type machine struct {
	cfg      config
	p        partition
	mem      []byte
	ioapic   *ioapic
	devs     []*device
	vsock    *vsock
	rtcSel   byte
	done     chan struct{}
	stopped  atomic.Bool
	reason   atomic.Value
	ioMu     sync.RWMutex
	wg       sync.WaitGroup
	vps      int // vCPUs made
	freeOnce sync.Once
}

// oneAtATime: Windows runs one VM with memory per process. A second one
// fails late and unclearly (0xc0370008), so it is refused here.
var oneAtATime atomic.Bool

var errSecond = errors.New("this process already runs a VM")

func start(cfg config) (*machine, error) {
	if !oneAtATime.CompareAndSwap(false, true) {
		return nil, errSecond
	}
	m := &machine{cfg: cfg, done: make(chan struct{})}
	r, _, _ := pCreate.Call(uintptr(unsafe.Pointer(&m.p.h)))
	if err := hr("WHvCreatePartition", r); err != nil {
		oneAtATime.Store(false)
		return nil, err
	}
	fail := func(err error) (*machine, error) {
		m.reason.Store(err.Error())
		m.free()
		return nil, err
	}
	if err := m.p.set32(propCPUs, uint32(cfg.cpus)); err != nil {
		return fail(err)
	}
	if err := m.p.set32(propApicMode, 2); err != nil { // x2APIC
		return fail(err)
	}
	if err := m.p.set64(propExits, 1<<1); err != nil { // unknown MSRs come to us
		return fail(err)
	}
	// Hyper-V enlightenments, so Linux need not work out its clocks.
	have, err := capability(capSynthetic)
	if err != nil {
		return fail(err)
	}
	if err := m.p.set(propSynthetic, unsafe.Pointer(&have), 16); err != nil {
		return fail(err)
	}
	r, _, _ = pSetup.Call(m.p.h)
	if err := hr("WHvSetupPartition", r); err != nil {
		return fail(err)
	}

	if m.mem, err = allocGuest(uint64(cfg.memMB) << 20); err != nil {
		return fail(err)
	}
	m.ioapic = &ioapic{p: m.p}
	for i := range m.ioapic.pins {
		m.ioapic.pins[i] = 1 << 16
	}
	blk, err := newBlk(m, cfg.disk, cfg.readOnly)
	if err != nil {
		return fail(err)
	}
	m.vsock = newVsock(m)
	m.devs = []*device{newConsole(m, cfg.console), blk, newRNG(m), m.vsock.dev}
	if cfg.more != nil {
		m.devs = append(m.devs, cfg.more(m)...)
	}
	for i, d := range m.devs {
		d.irq = firstDevIRQ + i
	}
	entry, err := load(m.mem, cfg.files, cfg.cmdline, cfg.cpus, len(m.devs))
	if err != nil {
		return fail(err)
	}
	r, _, _ = pMap.Call(m.p.h, uintptr(unsafe.Pointer(&m.mem[0])), 0, uintptr(len(m.mem)), 7)
	if err := hr("WHvMapGpaRange", r); err != nil {
		return fail(err)
	}
	if err := m.mapEarly(earlyMB << 20); err != nil {
		return fail(err)
	}
	for i := 0; i < cfg.cpus; i++ {
		r, _, _ = pCreateVP.Call(m.p.h, uintptr(i), 0)
		if err := hr("WHvCreateVirtualProcessor", r); err != nil {
			return fail(err)
		}
		m.vps++
	}
	if err := bootRegs(m.p, entry); err != nil {
		return fail(err)
	}
	for i := 0; i < cfg.cpus; i++ {
		m.wg.Add(1)
		go m.run(uint32(i))
	}
	return m, nil
}

func (m *machine) stop(why string) {
	if m.stopped.Swap(true) {
		return
	}
	m.reason.CompareAndSwap(nil, why)
	close(m.done)
	for i := 0; i < m.vps; i++ {
		pCancel.Call(m.p.h, uintptr(i), 0)
	}
}

// earlyMB is how much guest memory is really mapped before the start.
// Without it the guest leaves the CPU at each first touch of a page, which
// makes the boot three times slower. More does not help.
const earlyMB = 256

// mapEarly maps n bytes: half at the bottom (kernel) and half at the top
// (initramfs and Linux's first allocations), in parallel pieces.
func (m *machine) mapEarly(n uint64) error {
	const piece = 4 << 20
	top := uint64(len(m.mem))
	n = min(n, top)
	var wg sync.WaitGroup
	var first atomic.Value
	lim := make(chan struct{}, 6)
	for at := uint64(0); at < top; at += piece {
		if at >= n/2 && at < top-n/2 {
			continue
		}
		wg.Add(1)
		lim <- struct{}{}
		go func() {
			defer wg.Done()
			if err := m.p.populate(at, min(piece, top-at)); err != nil {
				first.CompareAndSwap(nil, err)
			}
			<-lim
		}()
	}
	wg.Wait()
	if err, ok := first.Load().(error); ok {
		return err
	}
	return nil
}

// free waits for the vCPUs and the devices and removes the VM. Windows
// clears the freed guest memory before it gives the pages to anyone.
func (m *machine) free() {
	m.stop("forced")
	m.wg.Wait()
	m.freeOnce.Do(func() {
		m.ioMu.Lock() // the disk request in flight
		defer m.ioMu.Unlock()
		for _, d := range m.devs {
			d.shut()
		}
		for i := 0; i < m.vps; i++ {
			pDeleteVP.Call(m.p.h, uintptr(i))
		}
		pDelete.Call(m.p.h)
		if m.mem != nil {
			freeGuest(m.mem)
			m.mem = nil
		}
		oneAtATime.Store(false)
	})
}

func (m *machine) run(vp uint32) {
	defer m.wg.Done()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	x := make([]byte, 224)
	xp := uintptr(unsafe.Pointer(&x[0]))
	u32 := func(o int) uint32 { return binary.LittleEndian.Uint32(x[o:]) }
	u64 := func(o int) uint64 { return binary.LittleEndian.Uint64(x[o:]) }
	for !m.stopped.Load() {
		r, _, _ := pRun.Call(m.p.h, uintptr(vp), xp, 224)
		if err := hr("WHvRunVirtualProcessor", r); err != nil {
			m.stop(err.Error())
			return
		}
		rip := u64(32)
		ilen := uint64(x[10] & 0xf)
		switch reason := u32(0); reason {
		case 1: // memory
			gpa := u64(72)
			n, err := m.mmio(vp, gpa, x[52:52+min(16, int(x[48]))])
			if err != nil {
				m.stop(fmt.Sprintf("mmio at %#x rip %#x: %v", gpa, rip, err))
				return
			}
			m.p.setRegs(vp, []uint32{rRip}, []regVal{{rip + uint64(n)}})
		case 2: // port
			info, port := u32(68), le.Uint16(x[72:])
			size := info >> 1 & 7
			if info&(1<<4) != 0 {
				m.stop("string port access")
				return
			}
			rax := u64(80)
			if info&1 != 0 {
				m.portOut(port, uint32(rax))
			} else {
				mask := uint64(1)<<(8*size) - 1
				v := uint64(m.portIn(port)) & mask
				if size == 4 {
					rax = v
				} else {
					rax = rax&^mask | v
				}
			}
			m.p.setRegs(vp, []uint32{rRip, rRax}, []regVal{{rip + ilen}, {rax}})
		case 0x1000: // MSR nobody implements: reads give 0, writes are ignored
			names, vals := []uint32{rRip}, []regVal{{rip + ilen}}
			if u32(48)&1 == 0 {
				names, vals = append(names, rRax, rRdx), append(vals, regVal{}, regVal{})
			}
			m.p.setRegs(vp, names, vals)
		case 0x2001: // cancelled
		case 8:
			m.stop("halt")
		default:
			m.stop(fmt.Sprintf("cpu %d exit %#x rip %#x", vp, reason, rip))
			return
		}
	}
}

func (m *machine) portIn(port uint16) uint32 {
	switch port {
	case 0x71:
		return uint32(m.rtc())
	case 0x3fd:
		return 0x60
	case portSleep + 1, portSleep, portReset, 0x70:
		return 0
	}
	return 0xffffffff
}

func (m *machine) portOut(port uint16, v uint32) {
	switch port {
	case 0x70:
		m.rtcSel = byte(v) & 0x7f
	case 0x3f8:
		m.cfg.console([]byte{byte(v)})
	case portSleep:
		if v&0x20 != 0 && v>>2&7 == 5 {
			m.stop("power off")
		}
	case portReset:
		m.stop("reset")
	}
}

// rtc is a read-only CMOS clock in UTC, so the guest starts with the right time.
func (m *machine) rtc() byte { return rtcAt(m.rtcSel, time.Now().UTC()) }

// rtcAt is what the clock's register holds at t. Linux on x86 reads the time as
// BCD whatever register B says (RTC_ALWAYS_BCD), so it is BCD.
func rtcAt(register byte, t time.Time) byte {
	bcd := func(n int) byte { return byte(n/10<<4 | n%10) }
	switch register {
	case 0:
		return bcd(t.Second())
	case 2:
		return bcd(t.Minute())
	case 4:
		return bcd(t.Hour())
	case 6:
		return bcd(int(t.Weekday()) + 1)
	case 7:
		return bcd(t.Day())
	case 8:
		return bcd(int(t.Month()))
	case 9:
		return bcd(t.Year() % 100)
	case 0x32:
		return bcd(t.Year() / 100)
	case 0xa:
		return 0x26
	case 0xb:
		return 0x02 // BCD, 24 hour
	case 0xd:
		return 0x80
	}
	return 0
}

// mmio decodes the one instruction that touched a device and carries it out.
// Linux only uses plain moves for device registers.
func (m *machine) mmio(vp uint32, gpa uint64, in []byte) (int, error) {
	i, size, rexR, rexW := 0, 4, uint32(0), false
	at := func() byte {
		if i < len(in) {
			i++
			return in[i-1]
		}
		i++
		return 0
	}
	op := at()
	for op == 0x66 || op == 0x2e || op == 0x3e {
		if op == 0x66 {
			size = 2
		}
		op = at()
	}
	if op&0xf0 == 0x40 {
		rexR, rexW = uint32(op>>2&1)<<3, op&8 != 0
		op = at()
	}
	if rexW {
		size = 8
	}
	kind, zero := byte(0), size == 4
	switch op {
	case 0x8b:
		kind = 'r'
	case 0x8a:
		kind, size = 'r', 1
	case 0x89:
		kind = 'w'
	case 0x88:
		kind, size = 'w', 1
	case 0xc7:
		kind = 'i'
	case 0xc6:
		kind, size = 'i', 1
	case 0x0f:
		switch at() {
		case 0xb6:
			kind, size, zero = 'r', 1, true
		case 0xb7:
			kind, size, zero = 'r', 2, true
		}
	}
	if kind == 0 || size == 8 || len(in) == 0 {
		return 0, fmt.Errorf("instruction % x", in)
	}
	mod := at()
	reg := uint32(mod>>3&7) | rexR
	if mod>>6 != 3 {
		base := mod & 7
		if base == 4 {
			base = at() & 7
			if base == 5 && mod>>6 == 0 {
				i += 4
			}
		} else if base == 5 && mod>>6 == 0 {
			i += 4
		}
		switch mod >> 6 {
		case 1:
			i++
		case 2:
			i += 4
		}
	}
	var v uint32
	if kind == 'i' {
		n := size
		for k := 0; k < n; k++ {
			v |= uint32(at()) << (8 * k)
		}
	}
	if i > len(in) {
		return 0, fmt.Errorf("cut instruction % x", in)
	}
	highByte := size == 1 && reg >= 4 && reg < 8 && in[0]&0xf0 != 0x40
	if highByte && !zero {
		return 0, fmt.Errorf("high byte register % x", in)
	}
	if kind == 'r' {
		v = m.devRead(gpa, size)
		val := uint64(v)
		if !zero {
			mask := uint64(1)<<(8*size) - 1
			val = m.p.getReg(vp, reg)&^mask | val&mask
		}
		return i, m.p.setRegs(vp, []uint32{reg}, []regVal{{val}})
	}
	if kind == 'w' {
		v = uint32(m.p.getReg(vp, reg))
	}
	m.devWrite(gpa, v)
	return i, nil
}

func (m *machine) dev(gpa uint64) (*device, uint64) {
	if i := (gpa - mmioBase) / mmioStride; gpa >= mmioBase && i < uint64(len(m.devs)) {
		return m.devs[i], gpa % mmioStride
	}
	return nil, 0
}

func (m *machine) devRead(gpa uint64, n int) uint32 {
	if d, off := m.dev(gpa); d != nil {
		return d.read(off, n)
	}
	if gpa&^0xfff == ioapicBase {
		return m.ioapic.read(gpa & 0xfff)
	}
	return 0xffffffff
}

func (m *machine) devWrite(gpa uint64, v uint32) {
	if d, off := m.dev(gpa); d != nil {
		if off == 0x50 {
		} else {
		}
		d.writeReg(off, v)
	} else if gpa&^0xfff == ioapicBase {
		m.ioapic.write(gpa&0xfff, v)
	} else {
	}
}
