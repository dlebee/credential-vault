//go:build windows

package whp

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
)

const (
	gdtAt     = 0x500
	zeroPage  = 0x7000
	pageTable = 0x9000
	cmdlineAt = 0x20000
)

type bootFiles struct {
	bz     []byte // vmlinuz: its setup header holds the boot parameters
	elf    []byte // the same kernel, unpacked when the image was built
	initrd []byte
}

// load writes kernel, initramfs, boot parameters, page tables and GDT into
// guest memory and returns the 64-bit entry point.
func load(mem []byte, b bootFiles, cmdline string, cpus, devs int) (uint64, error) {
	le := binary.LittleEndian
	var entry uint64
	if len(b.bz) < 0x300 || string(b.bz[0x202:0x206]) != "HdrS" {
		return 0, errors.New("not a bzImage")
	}
	f, err := elf.NewFile(bytes.NewReader(b.elf))
	if err != nil {
		return 0, err
	}
	top := uint64(0)
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD {
			continue
		}
		if p.Paddr < 0x100000 || p.Paddr+p.Memsz > uint64(len(mem)) || p.Off+p.Filesz > uint64(len(b.elf)) {
			return 0, errors.New("the kernel does not fit")
		}
		copy(mem[p.Paddr:], b.elf[p.Off:p.Off+p.Filesz])
		top = max(top, p.Paddr+p.Memsz)
	}
	entry = f.Entry
	if uint64(len(b.initrd))+0x1000 > uint64(len(mem))-top {
		return 0, errors.New("the initramfs does not fit")
	}

	z := mem[zeroPage : zeroPage+4096]
	copy(z[0x1f1:], b.bz[0x1f1:0x202+int(b.bz[0x201])])
	z[0x210] = 0xff // boot loader: unregistered
	z[0x211] |= 1   // loaded high
	at := (uint64(len(mem)) - uint64(len(b.initrd))) &^ 0xfff
	copy(mem[at:], b.initrd)
	le.PutUint32(z[0x218:], uint32(at))
	le.PutUint32(z[0x21c:], uint32(len(b.initrd)))
	copy(mem[cmdlineAt:], cmdline+"\x00")
	le.PutUint32(z[0x228:], cmdlineAt)
	le.PutUint64(z[0x70:], writeACPI(mem, cpus, devs))
	e820 := func(i int, a, n uint64, typ uint32) {
		e := z[0x2d0+20*i:]
		le.PutUint64(e, a)
		le.PutUint64(e[8:], n)
		le.PutUint32(e[16:], typ)
		z[0x1e8] = byte(i + 1)
	}
	e820(0, 0, 0x9fc00, 1)
	e820(1, acpiBase, 0x20000, 2)
	e820(2, 0x100000, uint64(len(mem))-0x100000, 1)

	// Identity map of the first 4 GiB with 2 MiB pages.
	le.PutUint64(mem[pageTable:], pageTable+0x1000|3)
	for i := uint64(0); i < 4; i++ {
		pd := uint64(pageTable) + 0x2000 + i*0x1000
		le.PutUint64(mem[pageTable+0x1000+8*i:], pd|3)
		for j := uint64(0); j < 512; j++ {
			le.PutUint64(mem[pd+8*j:], i<<30|j<<21|0x83)
		}
	}
	for i, d := range []uint64{0, 0, 0x00af9b000000ffff, 0x00cf93000000ffff, 0x008f8b000000ffff} {
		le.PutUint64(mem[gdtAt+8*i:], d)
	}
	return entry, nil
}

func bootRegs(p partition, entry uint64) error {
	names := []uint32{rCs, rDs, rEs, rSs, rFs, rGs, rTr, rGdtr, rIdtr, rCr0, rCr3, rCr4, rEfer, rRflags, rRip, rRsi, rRsp}
	d := seg(0, 0xffffffff, 0x18, 0xc093)
	vals := []regVal{seg(0, 0xffffffff, 0x10, 0xa09b), d, d, d, d, d, seg(0, 0xffff, 0x20, 0x8b),
		table(gdtAt, 39), table(0, 0), {0x80000033}, {pageTable}, {0x20}, {0x500}, {2}, {entry}, {zeroPage}, {0x8ff0}}
	return p.setRegs(0, names, vals)
}
