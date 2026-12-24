//go:build windows

package whp

// The few calls of the Windows Hypervisor Platform (WinHvPlatform.dll) a tiny
// VM needs. Codes and layouts are from WinHvPlatformDefs.h, SDK 10.0.22621.

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	whp          = windows.NewLazySystemDLL("WinHvPlatform.dll")
	pCap         = whp.NewProc("WHvGetCapability")
	pCreate      = whp.NewProc("WHvCreatePartition")
	pSetup       = whp.NewProc("WHvSetupPartition")
	pDelete      = whp.NewProc("WHvDeletePartition")
	pSetProp     = whp.NewProc("WHvSetPartitionProperty")
	pMap         = whp.NewProc("WHvMapGpaRange")
	pCreateVP    = whp.NewProc("WHvCreateVirtualProcessor")
	pDeleteVP    = whp.NewProc("WHvDeleteVirtualProcessor")
	pRun         = whp.NewProc("WHvRunVirtualProcessor")
	pCancel      = whp.NewProc("WHvCancelRunVirtualProcessor")
	pGetRegs     = whp.NewProc("WHvGetVirtualProcessorRegisters")
	pSetRegs     = whp.NewProc("WHvSetVirtualProcessorRegisters")
	pInterrupt   = whp.NewProc("WHvRequestInterrupt")
	pAdvise      = whp.NewProc("WHvAdviseGpaRange")
	k32          = windows.NewLazySystemDLL("kernel32.dll")
	virtualAlloc = k32.NewProc("VirtualAlloc")
	virtualFree  = k32.NewProc("VirtualFree")
)

func hr(name string, r uintptr) error {
	if int32(r) < 0 {
		return fmt.Errorf("%s: HRESULT 0x%08x", name, uint32(r))
	}
	return nil
}

const (
	capFeatures   = 0x1
	capVendor     = 0x1000
	capTscHz      = 0x1004
	capApicHz     = 0x1005
	capSynthetic  = 0x1008
	propExits     = 0x1
	propSecDomain = 0x3
	propCpuidList = 0x1004
	propApicMode  = 0x1005
	propSynthetic = 0x100C
	propCPUs      = 0x1fff
)

func capability(code uint32) (q [4]uint64, err error) {
	var n uint32
	r, _, _ := pCap.Call(uintptr(code), uintptr(unsafe.Pointer(&q)), unsafe.Sizeof(q), uintptr(unsafe.Pointer(&n)))
	return q, hr("WHvGetCapability", r)
}

type partition struct{ h uintptr }

func (p partition) set(code uint32, v unsafe.Pointer, n uintptr) error {
	r, _, _ := pSetProp.Call(p.h, uintptr(code), uintptr(v), n)
	return hr(fmt.Sprintf("WHvSetPartitionProperty 0x%x", code), r)
}
func (p partition) set32(code, v uint32) error { return p.set(code, unsafe.Pointer(&v), 4) }
func (p partition) set64(code uint32, v uint64) error {
	return p.set(code, unsafe.Pointer(&v), 8)
}

type regVal [2]uint64

const (
	rRax    = 0x0
	rRbx    = 0x3
	rRcx    = 0x1
	rRdx    = 0x2
	rRsp    = 0x4
	rRsi    = 0x6
	rRip    = 0x10
	rRflags = 0x11
	rEs     = 0x12
	rCs     = 0x13
	rSs     = 0x14
	rDs     = 0x15
	rFs     = 0x16
	rGs     = 0x17
	rTr     = 0x19
	rIdtr   = 0x1a
	rGdtr   = 0x1b
	rCr0    = 0x1c
	rCr3    = 0x1e
	rCr4    = 0x1f
	rEfer   = 0x2001
)

func (p partition) setRegs(vp uint32, names []uint32, vals []regVal) error {
	r, _, _ := pSetRegs.Call(p.h, uintptr(vp), uintptr(unsafe.Pointer(&names[0])), uintptr(len(names)), uintptr(unsafe.Pointer(&vals[0])))
	return hr("WHvSetVirtualProcessorRegisters", r)
}
func (p partition) getReg(vp, name uint32) uint64 {
	var v regVal
	pGetRegs.Call(p.h, uintptr(vp), uintptr(unsafe.Pointer(&name)), 1, uintptr(unsafe.Pointer(&v)))
	return v[0]
}

func seg(base uint64, limit uint32, sel, attr uint16) regVal {
	return regVal{base, uint64(limit) | uint64(sel)<<32 | uint64(attr)<<48}
}
func table(base uint64, limit uint16) regVal { return regVal{uint64(limit) << 48, base} }

// interrupt injects an edge-triggered interrupt into the emulated local APIC.
func (p partition) interrupt(vector, dest uint32, logical bool, lowest bool) error {
	var c struct {
		bits         uint64
		dest, vector uint32
	}
	if lowest {
		c.bits |= 1
	}
	if logical {
		c.bits |= 1 << 8
	}
	c.dest, c.vector = dest, vector
	r, _, _ := pInterrupt.Call(p.h, uintptr(unsafe.Pointer(&c)), 16)
	return hr("WHvRequestInterrupt", r)
}

// populate asks the hypervisor to map guest pages now, so the guest does not
// leave the CPU once for every page it touches first.
func (p partition) populate(at, n uint64) error {
	if n == 0 {
		return nil
	}
	rg := [2]uint64{at, n}
	how := [2]uint32{0, 1} // map now, for writing
	r, _, _ := pAdvise.Call(p.h, uintptr(unsafe.Pointer(&rg)), 1, 0, uintptr(unsafe.Pointer(&how)), 8)
	return hr("WHvAdviseGpaRange", r)
}

// allocGuest reserves zeroed pages. Windows gives them real memory on first use.
func allocGuest(n uint64) ([]byte, error) {
	a, _, err := virtualAlloc.Call(0, uintptr(n), 0x3000, 0x04)
	if a == 0 {
		return nil, fmt.Errorf("VirtualAlloc %d: %w", n, err)
	}
	return unsafe.Slice(*(**byte)(unsafe.Pointer(&a)), n), nil
}
func freeGuest(b []byte) { virtualFree.Call(uintptr(unsafe.Pointer(&b[0])), 0, 0x8000) }
