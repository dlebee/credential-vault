//go:build windows

package whp

import (
	"crypto/rand"
	"encoding/binary"
	"os"
	"sync"
)

var le = binary.LittleEndian

type buf struct {
	b     []byte
	write bool // the device writes, the guest reads
}

type queue struct {
	num               uint16
	ready             bool
	desc, avail, used uint64
	last              uint16
}

// device is one virtio-mmio device (virtio 1.x). Backends run under mu.
type device struct {
	busy     sync.Mutex // held while a request is carried out; taken before mu
	mu       sync.Mutex
	vm       *machine
	irq      int
	id       uint32
	features uint64
	config   []byte
	q        []queue
	notify   func(q int)
	onReady  func()
	onConfig func(off uint64, v uint32) // the guest wrote to config
	fsel     uint32
	qsel     uint32
	isr      uint32
	status   uint32
	dead     bool // the machine is being taken apart
}

func (d *device) read(off uint64, n int) uint32 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if off >= 0x100 {
		var v [4]byte
		if int(off-0x100) < len(d.config) {
			copy(v[:n], d.config[off-0x100:])
		}
		return le.Uint32(v[:])
	}
	switch off {
	case 0x00:
		return 0x74726976
	case 0x04:
		return 2
	case 0x08:
		return d.id
	case 0x10:
		f := d.features | 1<<32
		if d.fsel == 1 {
			return uint32(f >> 32)
		} else if d.fsel == 0 {
			return uint32(f)
		}
	case 0x34:
		if int(d.qsel) < len(d.q) {
			return 256
		}
	case 0x44:
		if int(d.qsel) < len(d.q) && d.q[d.qsel].ready {
			return 1
		}
	case 0x60:
		return d.isr
	case 0x70:
		return d.status
	case 0xb0, 0xb4, 0xb8, 0xbc: // no shared memory: 0 would be an empty one
		return 0xffffffff
	}
	return 0
}

// maxTransfer bounds what one console, entropy or vsock request may cost.
const maxTransfer = 128 << 10

func (d *device) writeReg(off uint64, v uint32) {
	if off >= 0x100 {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.onConfig != nil {
			d.onConfig(off-0x100, v)
		}
		return
	}
	if off == 0x70 && v == 0 { // a reset waits for the request in flight
		d.busy.Lock()
		defer d.busy.Unlock()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	lo := func(p *uint64) { *p = *p&^0xffffffff | uint64(v) }
	hi := func(p *uint64) { *p = *p&0xffffffff | uint64(v)<<32 }
	switch off {
	case 0x14:
		d.fsel = v
		return
	case 0x30:
		d.qsel = v
		return
	case 0x50:
		if int(v) < len(d.q) && d.q[v].ready {
			d.notify(int(v))
		}
		return
	case 0x64:
		d.isr &^= v
		return
	case 0x70:
		old := d.status
		d.status = v
		if v == 0 {
			for i := range d.q {
				d.q[i] = queue{}
			}
			d.isr = 0
		} else if v&4 != 0 && old&4 == 0 && d.onReady != nil {
			d.onReady()
		}
		return
	}
	if int(d.qsel) >= len(d.q) {
		return
	}
	q := &d.q[d.qsel]
	switch off {
	case 0x38:
		if v > 0 && v <= 256 && v&(v-1) == 0 {
			q.num = uint16(v)
		}
	case 0x44:
		q.ready = v == 1 && q.num > 0
	case 0x80:
		lo(&q.desc)
	case 0x84:
		hi(&q.desc)
	case 0x90:
		lo(&q.avail)
	case 0x94:
		hi(&q.avail)
	case 0xa0:
		lo(&q.used)
	case 0xa4:
		hi(&q.used)
	}
}

// guest returns guest memory, or nil when the guest names memory it does not have.
func (d *device) guest(a, n uint64) []byte {
	if d.dead {
		return nil
	}
	m := uint64(len(d.vm.mem))
	if a > m || n > m-a {
		return nil
	}
	return d.vm.mem[a : a+n]
}

// pop takes the next request. ok is false when the queue is empty or malformed.
func (d *device) pop(i int) (head uint16, bufs []buf, ok bool) {
	q := &d.q[i]
	if !q.ready {
		return
	}
	av := d.guest(q.avail, 4+2*uint64(q.num))
	if av == nil || le.Uint16(av[2:]) == q.last {
		return
	}
	head = le.Uint16(av[4+2*(q.last%q.num):])
	q.last++
	table := d.guest(q.desc, 16*uint64(q.num))
	for at, n := head, 0; n < int(q.num); n++ {
		if table == nil || at >= q.num {
			return 0, nil, false
		}
		e := table[16*int(at):]
		fl := le.Uint16(e[12:])
		b := d.guest(le.Uint64(e), uint64(le.Uint32(e[8:])))
		if b == nil {
			return 0, nil, false
		}
		bufs = append(bufs, buf{b, fl&2 != 0})
		if fl&1 == 0 {
			return head, bufs, true
		}
		at = le.Uint16(e[14:])
	}
	return 0, nil, false
}

func (d *device) push(i int, head uint16, n int) {
	q := &d.q[i]
	u := d.guest(q.used, 4+8*uint64(q.num))
	if u == nil {
		return
	}
	idx := le.Uint16(u[2:])
	e := u[4+8*int(idx%q.num):]
	le.PutUint32(e, uint32(head))
	le.PutUint32(e[4:], uint32(n))
	storeUsed(&u[0], idx+1)
}

func (d *device) kick() {
	if d.dead {
		return
	}
	d.isr |= 1
	d.vm.ioapic.raise(d.irq)
}

// changed tells the guest its config is new.
func (d *device) changed() {
	if d.dead {
		return
	}
	d.isr |= 2
	d.vm.ioapic.raise(d.irq)
}

func newConsole(vm *machine, out func([]byte)) *device {
	d := &device{vm: vm, id: 3, q: make([]queue, 2)}
	d.notify = func(q int) {
		if q != 1 {
			return
		}
		any := false
		for {
			h, bufs, ok := d.pop(1)
			if !ok {
				break
			}
			for _, b := range bufs {
				out(b.b[:min(len(b.b), maxTransfer)])
			}
			d.push(1, h, 0)
			any = true
		}
		if any {
			d.kick()
		}
	}
	return d
}

func newRNG(vm *machine) *device {
	d := &device{vm: vm, id: 4, q: make([]queue, 1)}
	d.notify = func(int) {
		for {
			h, bufs, ok := d.pop(0)
			if !ok {
				return
			}
			n := 0
			for _, b := range bufs {
				if b.write {
					k := min(len(b.b), maxTransfer-n)
					rand.Read(b.b[:k])
					if n += k; k < len(b.b) {
						break
					}
				}
			}
			d.push(0, h, n)
			d.kick()
		}
	}
	return d
}

func newBlk(vm *machine, f *os.File, readOnly bool) (*device, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	d := &device{vm: vm, id: 2, q: make([]queue, 1), config: make([]byte, 64)}
	d.features = 1<<9 | 1<<2 // flush, seg_max
	if readOnly {
		d.features |= 1 << 5
	}
	le.PutUint64(d.config, uint64(size)/512)
	le.PutUint32(d.config[12:], 126)
	do := func(bufs []buf) (int, byte) {
		if len(bufs) < 2 || len(bufs[0].b) < 16 {
			return 0, 1
		}
		op, at := le.Uint32(bufs[0].b), int64(le.Uint64(bufs[0].b[8:]))*512
		n := 0
		for _, b := range bufs[1 : len(bufs)-1] {
			if at < 0 || at+int64(len(b.b)) > size {
				return n, 1
			}
			var err error
			switch op {
			case 0:
				_, err = f.ReadAt(b.b, at)
				n += len(b.b)
			case 1:
				_, err = f.WriteAt(b.b, at)
			case 8:
				copy(b.b, "credential-vault")
				n += len(b.b)
			default:
				return n, 2
			}
			if err != nil {
				return n, 1
			}
			at += int64(len(b.b))
		}
		if op == 4 && f.Sync() != nil {
			return 0, 1
		}
		return n, 0
	}
	// Disk work runs beside the vCPU, so a slow read does not stop the guest.
	wake := make(chan struct{}, 1)
	d.notify = func(int) {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	go func() {
		for {
			select {
			case <-wake:
			case <-vm.done:
				return
			}
			for {
				d.busy.Lock()
				d.mu.Lock()
				h, bufs, ok := d.pop(0)
				d.mu.Unlock()
				if !ok {
					d.busy.Unlock()
					break
				}
				vm.ioMu.RLock()
				if vm.stopped.Load() {
					vm.ioMu.RUnlock()
					d.busy.Unlock()
					return
				}
				n, st := do(bufs)
				if s := bufs[len(bufs)-1].b; len(s) > 0 {
					s[0] = st
				}
				d.mu.Lock()
				d.push(0, h, n+1)
				d.kick()
				d.mu.Unlock()
				vm.ioMu.RUnlock()
				d.busy.Unlock()
			}
		}
	}()
	return d, nil
}

// shut takes guest memory away from the device. After it returns the device
// touches neither guest memory nor the partition.
func (d *device) shut() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dead = true
	for i := range d.q {
		d.q[i] = queue{}
	}
}
