//go:build windows

package whp

// A virtio keyboard and a virtio pointer that says where it is, like a tablet.
// Codes are Linux's (input-event-codes.h).

const (
	evSyn, evKey, evRel, evAbs = 0, 1, 2, 3
	// MaxPointer is the pointer's farthest place, right and down.
	MaxPointer = 32767
	maxWaiting = 4096
)

type input struct {
	dev     *device
	waiting [][3]uint32
}

func newInput(m *machine, name string, bits map[uint32][]int, abs bool) *input {
	in := &input{}
	d := &device{vm: m, id: 18, q: make([]queue, 2), config: make([]byte, 136)}
	var sel, sub byte
	d.onConfig = func(off uint64, v uint32) {
		switch off {
		case 0:
			sel = byte(v)
		case 1:
			sub = byte(v)
		default:
			return
		}
		clear(d.config)
		d.config[0], d.config[1] = sel, sub
		u, n := d.config[8:], 0
		switch {
		case sel == 1 && sub == 0:
			n = copy(u, name)
		case sel == 3 && sub == 0: // bus, vendor, product, version
			u[0], u[2], u[4], u[6] = 6, 0x27, byte(len(name)), 1
			n = 8
		case sel == 0x11:
			for _, b := range bits[uint32(sub)] {
				u[b/8] |= 1 << (b % 8)
				n = max(n, b/8+1)
			}
		case sel == 0x12 && abs && sub < 2:
			le.PutUint32(u[4:], MaxPointer)
			n = 20
		}
		d.config[2] = byte(n)
	}
	d.notify = func(q int) {
		if q == 0 {
			in.flush()
			return
		}
		for { // the keyboard's lights: nobody looks
			h, _, ok := d.pop(1)
			if !ok {
				return
			}
			d.push(1, h, 0)
			d.kick()
		}
	}
	in.dev = d
	return in
}

func newKeyboard(m *machine) *input {
	var keys []int
	for k := 1; k < 128; k++ {
		keys = append(keys, k)
	}
	return newInput(m, "Credential Vault keyboard", map[uint32][]int{evKey: keys}, false)
}

func newPointer(m *machine) *input {
	return newInput(m, "Credential Vault pointer", map[uint32][]int{
		evKey: {0x110, 0x111, 0x112}, evRel: {6, 8, 11, 12}, evAbs: {0, 1}}, true)
}

// send gives the guest events that belong together: type, code and value each.
func (in *input) send(events ...[3]uint32) {
	in.dev.mu.Lock()
	defer in.dev.mu.Unlock()
	if len(in.waiting) > maxWaiting {
		return // it is not reading
	}
	in.waiting = append(append(in.waiting, events...), [3]uint32{evSyn, 0, 0})
	in.flush()
}

func (in *input) flush() {
	any := false
	for len(in.waiting) > 0 {
		h, bufs, ok := in.dev.pop(0)
		if !ok {
			break
		}
		if e := in.waiting[0]; len(bufs) > 0 && bufs[0].write && len(bufs[0].b) >= 8 {
			b := bufs[0].b
			le.PutUint16(b, uint16(e[0]))
			le.PutUint16(b[2:], uint16(e[1]))
			le.PutUint32(b[4:], e[2])
		}
		in.waiting = in.waiting[1:]
		in.dev.push(0, h, 8)
		any = true
	}
	if any {
		in.dev.kick()
	}
}
