//go:build windows

package whp

import "encoding/binary"

// Hardware-reduced ACPI: tells Linux there is no PIC, PIT, keyboard controller
// or VGA to probe (each probe is wasted milliseconds), lists the CPUs, the
// IOAPIC and the virtio-mmio devices, and gives it a power-off register.

const (
	acpiBase    = 0xe0000
	portSleep   = 0x600
	portReset   = 0x602
	mmioBase    = 0xd0000000
	mmioStride  = 0x1000
	ioapicBase  = 0xfec00000
	firstDevIRQ = 5
)

func pkg(op []byte, body []byte) []byte {
	var l []byte
	switch n := len(body); {
	case n+1 < 0x40:
		l = []byte{byte(n + 1)}
	case n+2 < 0x1000:
		n += 2
		l = []byte{0x40 | byte(n&0xf), byte(n >> 4)}
	default:
		n += 3
		l = []byte{0x80 | byte(n&0xf), byte(n >> 4), byte(n >> 12)}
	}
	return append(append(append([]byte{}, op...), l...), body...)
}

func dsdt(devs int) []byte {
	out := append([]byte{0x08}, "_S5_"...)
	out = append(out, pkg([]byte{0x12}, []byte{4, 0x0a, 5, 0x0a, 5, 0, 0})...)
	sb := []byte("\\_SB_")
	for i := 0; i < devs; i++ {
		crs := []byte{0x86, 9, 0, 1}
		crs = binary.LittleEndian.AppendUint32(crs, uint32(mmioBase+i*mmioStride))
		crs = binary.LittleEndian.AppendUint32(crs, mmioStride)
		crs = append(crs, 0x89, 6, 0, 0x03, 1) // consumer, edge, active high
		crs = binary.LittleEndian.AppendUint32(crs, uint32(firstDevIRQ+i))
		crs = append(crs, 0x79, 0)
		d := []byte{'V', '0', '0', byte('0' + i)}
		d = append(append(d, 0x08), "_HID"...)
		d = append(append(append(d, 0x0d), "LNRO0005"...), 0)
		d = append(append(append(d, 0x08), "_UID"...), 0x0a, byte(i))
		d = append(append(d, 0x08), "_CRS"...)
		d = append(d, pkg([]byte{0x11}, append([]byte{0x0a, byte(len(crs))}, crs...))...)
		sb = append(sb, pkg([]byte{0x5b, 0x82}, d)...)
	}
	return append(out, pkg([]byte{0x10}, sb)...)
}

func sum(b []byte) (s byte) {
	for _, c := range b {
		s += c
	}
	return -s
}

func acpiTable(sig string, rev byte, body []byte) []byte {
	t := make([]byte, 36, 36+len(body))
	copy(t, sig)
	binary.LittleEndian.PutUint32(t[4:], uint32(36+len(body)))
	t[8] = rev
	copy(t[10:], "CVAULTMICROVM ")
	copy(t[28:], "CVLT")
	t[24], t[32] = 1, 1
	t = append(t, body...)
	t[9] = sum(t)
	return t
}

func writeACPI(mem []byte, cpus, devs int) uint64 {
	le := binary.LittleEndian
	at := uint64(acpiBase + 0x40)
	put := func(t []byte) uint64 {
		a := at
		copy(mem[a:], t)
		at = (at + uint64(len(t)) + 15) &^ 15
		return a
	}
	d := put(acpiTable("DSDT", 2, dsdt(devs)))

	f := make([]byte, 276-36)
	le.PutUint32(f[40-36:], uint32(d))
	le.PutUint16(f[109-36:], 1<<2)             // no VGA; no 8042, no legacy devices
	le.PutUint32(f[112-36:], 1<<20|1<<10|3<<4) // hardware-reduced, reset register, no fixed buttons
	gas := func(off int, port uint64) {
		g := f[off-36:]
		g[0], g[1], g[3] = 1, 8, 1
		le.PutUint64(g[4:], port)
	}
	gas(116, portReset)
	f[128-36] = 1
	le.PutUint64(f[140-36:], d)
	gas(244, portSleep)
	gas(256, portSleep+1)
	fadt := put(acpiTable("FACP", 6, f))

	m := le.AppendUint32(nil, 0xfee00000)
	m = le.AppendUint32(m, 0)
	for i := 0; i < cpus; i++ {
		m = append(m, 0, 8, byte(i), byte(i), 1, 0, 0, 0)
	}
	m = append(m, 1, 12, 0, 0)
	m = le.AppendUint32(m, ioapicBase)
	m = le.AppendUint32(m, 0)
	madt := put(acpiTable("APIC", 5, m))

	x := put(acpiTable("XSDT", 1, le.AppendUint64(le.AppendUint64(nil, fadt), madt)))
	r := mem[acpiBase : acpiBase+36]
	copy(r, "RSD PTR ")
	copy(r[9:], "CVAULT")
	r[15] = 2
	le.PutUint32(r[20:], 36)
	le.PutUint64(r[24:], x)
	r[8] = sum(r[:20])
	r[32] = sum(r)
	return acpiBase
}
