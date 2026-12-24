//go:build windows

package whp

// A virtio network card. What the guest sends goes to out; give is the other
// way. Frames that find no room are dropped, as on any network.

const (
	netHeader = 12
	maxFrame  = 1514
)

type nic struct {
	dev     *device
	waiting [][]byte
}

func newNIC(m *machine, mac [6]byte, out func([]byte)) *nic {
	n := &nic{}
	d := &device{vm: m, id: 1, q: make([]queue, 2), config: make([]byte, 12)}
	d.features = 1 << 5 // it has an address
	copy(d.config, mac[:])
	d.notify = func(q int) {
		if q == 0 {
			n.flush()
			return
		}
		any := false
		for {
			h, bufs, ok := d.pop(1)
			if !ok {
				break
			}
			frame := make([]byte, 0, netHeader+maxFrame)
			for _, b := range bufs {
				if len(frame)+len(b.b) <= cap(frame) {
					frame = append(frame, b.b...)
				}
			}
			if len(frame) > netHeader {
				out(frame[netHeader:])
			}
			d.push(1, h, 0)
			any = true
		}
		if any {
			d.kick()
		}
	}
	n.dev = d
	return n
}

func (n *nic) give(frame []byte) {
	n.dev.mu.Lock()
	defer n.dev.mu.Unlock()
	if len(n.waiting) < 1024 {
		n.waiting = append(n.waiting, frame)
	}
	n.flush()
}

func (n *nic) flush() {
	any := false
	for len(n.waiting) > 0 {
		h, bufs, ok := n.dev.pop(0)
		if !ok {
			break
		}
		msg := append(make([]byte, netHeader, netHeader+len(n.waiting[0])), n.waiting[0]...)
		msg[10] = 1 // one buffer
		n.waiting = n.waiting[1:]
		put := 0
		for _, b := range bufs {
			if b.write {
				put += copy(b.b, msg[put:])
			}
		}
		n.dev.push(0, h, put)
		any = true
	}
	if any {
		n.dev.kick()
	}
}
