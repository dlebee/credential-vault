//go:build windows

package whp

import (
	"sort"
	"time"
)

// A virtio 2D screen, for the throwaway browser. The guest draws in its own
// memory and names what changed; that is copied here for a window to show.

const (
	maxSide   = 8192
	maxPixels = 256 << 20 // bytes, all pictures together
	maxPieces = 1 << 17
)

// Area is a part of the screen.
type Area struct{ X, Y, W, H int }

func (a Area) join(b Area) Area {
	if a.W == 0 {
		return b
	}
	x, y := min(a.X, b.X), min(a.Y, b.Y)
	return Area{x, y, max(a.X+a.W, b.X+b.W) - x, max(a.Y+a.H, b.Y+b.H) - y}
}

func (a Area) within(w, h int) bool {
	return a.X >= 0 && a.Y >= 0 && a.W > 0 && a.H > 0 && a.X <= w-a.W && a.Y <= h-a.H
}

type picture struct {
	w, h   int
	pix    []byte // 4 bytes each: blue, green, red, unused
	pieces [][]byte
	ends   []int // where each piece ends, counted from the first
}

// from copies the guest's bytes at off into to.
func (p *picture) from(off int, to []byte) {
	i := sort.SearchInts(p.ends, off+1)
	for ; i < len(p.pieces) && len(to) > 0; i++ {
		b := p.pieces[i]
		n := copy(to, b[off-(p.ends[i]-len(b)):])
		to, off = to[n:], off+n
	}
}

type gpu struct {
	dev    *device
	w, h   int  // what the window has
	off    bool // unplugged for a moment, see resize
	asked  bool // the guest has looked since
	pics   map[uint32]*picture
	used   int
	shown  uint32 // the picture on the screen
	at     Area   // the part of it
	dirty  Area
	wakeUp chan struct{}
}

func newGPU(m *machine, w, h int) *gpu {
	g := &gpu{w: w, h: h, pics: map[uint32]*picture{}, wakeUp: make(chan struct{}, 1)}
	d := &device{vm: m, id: 16, q: make([]queue, 2), config: make([]byte, 16)}
	le.PutUint32(d.config[8:], 1) // screens
	d.onConfig = func(off uint64, v uint32) {
		if off == 4 {
			le.PutUint32(d.config, le.Uint32(d.config)&^v)
		}
	}
	d.notify = func(q int) {
		any := false
		for {
			head, bufs, ok := d.pop(q)
			if !ok {
				break
			}
			var in, out []byte
			for _, b := range bufs {
				if b.write {
					if out == nil {
						out = b.b
					}
				} else if len(in)+len(b.b) <= maxPieces*16+64 {
					in = append(in, b.b...) // a copy: the guest may change its own
				}
			}
			d.push(q, head, copy(out, g.answer(q, in)))
			any = true
		}
		if any {
			d.kick()
		}
	}
	g.dev = d
	return g
}

func (g *gpu) answer(q int, in []byte) []byte {
	const ok, okDisplay, refused = 0x1100, 0x1101, 0x1200
	reply := func(code uint32, n int) []byte {
		r := make([]byte, 24+n)
		le.PutUint32(r, code)
		if len(in) >= 24 && le.Uint32(in[4:])&1 != 0 { // a fence: done by now
			copy(r[4:20], in[4:20])
		}
		return r
	}
	if len(in) < 24 || q == 1 { // no cursor of its own: the guest draws it
		return reply(ok, 0)
	}
	arg := func(i int) uint32 {
		if 24+4*i+4 > len(in) {
			return 0
		}
		return le.Uint32(in[24+4*i:])
	}
	area := func(i int) Area { return Area{int(arg(i)), int(arg(i + 1)), int(arg(i + 2)), int(arg(i + 3))} }
	switch le.Uint32(in) {
	case 0x100: // which screens
		r := reply(okDisplay, 16*24)
		le.PutUint32(r[24+8:], uint32(g.w))
		le.PutUint32(r[24+12:], uint32(g.h))
		if g.asked = true; g.off {
			time.AfterFunc(50*time.Millisecond, g.plug)
		} else {
			le.PutUint32(r[24+16:], 1)
		}
		return r
	case 0x101: // a new picture: id, format, w, h
		w, h := int(arg(2)), int(arg(3))
		if arg(0) == 0 || g.pics[arg(0)] != nil || arg(1) != 1 && arg(1) != 2 || w < 1 || h < 1 || w > maxSide || h > maxSide || g.used+w*h*4 > maxPixels {
			return reply(refused, 0)
		}
		g.used += w * h * 4
		g.pics[arg(0)] = &picture{w: w, h: h, pix: make([]byte, w*h*4)}
	case 0x102:
		p := g.pics[arg(0)]
		if p == nil {
			return reply(refused, 0)
		}
		g.used -= len(p.pix)
		delete(g.pics, arg(0))
		if g.shown == arg(0) {
			g.shown = 0
		}
	case 0x103: // show: area, screen, id
		p := g.pics[arg(5)]
		if arg(5) == 0 && arg(4) == 0 {
			g.shown = 0
			break
		}
		if p == nil || arg(4) != 0 || !area(0).within(p.w, p.h) {
			return reply(refused, 0)
		}
		g.shown, g.at = arg(5), area(0)
		g.mark(Area{0, 0, g.at.W, g.at.H})
	case 0x104: // changed: area, id
		a := area(0)
		if p := g.pics[arg(4)]; p == nil || !a.within(p.w, p.h) {
			return reply(refused, 0)
		}
		if arg(4) == g.shown {
			x, y := max(a.X, g.at.X), max(a.Y, g.at.Y)
			w, h := min(a.X+a.W, g.at.X+g.at.W)-x, min(a.Y+a.H, g.at.Y+g.at.H)-y
			if w > 0 && h > 0 {
				g.mark(Area{x - g.at.X, y - g.at.Y, w, h})
			}
		}
	case 0x105: // copy here: area, offset (64 bits), id
		a, p := area(0), g.pics[arg(6)]
		off := uint64(arg(4)) | uint64(arg(5))<<32
		if p == nil || !a.within(p.w, p.h) || off > maxPixels {
			return reply(refused, 0)
		}
		for y := range a.H {
			row := ((a.Y+y)*p.w + a.X) * 4
			p.from(int(off)+y*p.w*4, p.pix[row:row+a.W*4])
		}
	case 0x106: // where it is in the guest's memory: id, count, then address and length each
		p, n := g.pics[arg(0)], int(arg(1))
		if p == nil || n > maxPieces || 32+16*n > len(in) {
			return reply(refused, 0)
		}
		p.pieces, p.ends = nil, nil
		end := 0
		for i := range n {
			e := in[32+16*i:]
			b := g.dev.guest(le.Uint64(e), uint64(le.Uint32(e[8:])))
			if b == nil {
				p.pieces, p.ends = nil, nil
				return reply(refused, 0)
			}
			end += len(b)
			p.pieces, p.ends = append(p.pieces, b), append(p.ends, end)
		}
	case 0x107:
		if p := g.pics[arg(0)]; p != nil {
			p.pieces, p.ends = nil, nil
		}
	default:
		return reply(refused, 0)
	}
	return reply(ok, 0)
}

func (g *gpu) mark(a Area) {
	g.dirty = g.dirty.join(a)
	select {
	case g.wakeUp <- struct{}{}:
	default:
	}
}

// take returns what changed since the last call: the whole screen's size, the
// part, and its pixels in to, which grows as needed.
func (g *gpu) take(to []byte) (w, h int, a Area, pix []byte) {
	g.dev.mu.Lock()
	defer g.dev.mu.Unlock()
	p := g.pics[g.shown]
	a, g.dirty = g.dirty, Area{}
	if p == nil || g.dev.dead || !a.within(g.at.W, g.at.H) {
		return 0, 0, Area{}, to
	}
	to = to[:0]
	for y := range a.H {
		row := ((g.at.Y+a.Y+y)*p.w + g.at.X + a.X) * 4
		to = append(to, p.pix[row:row+a.W*4]...)
	}
	return g.at.W, g.at.H, a, to
}

// resize asks the guest for another screen size. It only looks at the size of a
// screen that is new to it, so this one is unplugged and plugged in again.
func (g *gpu) resize(w, h int) {
	g.dev.mu.Lock()
	defer g.dev.mu.Unlock()
	if w == g.w && h == g.h && !g.off || w < 1 || h < 1 || w > maxSide || h > maxSide {
		return
	}
	g.w, g.h = w, h
	if !g.asked || g.off { // it will see the size when it looks
		return
	}
	g.off = true
	g.tell()
}

func (g *gpu) plug() {
	g.dev.mu.Lock()
	defer g.dev.mu.Unlock()
	if g.off {
		g.off = false
		g.tell()
	}
}

func (g *gpu) tell() {
	le.PutUint32(g.dev.config, le.Uint32(g.dev.config)|1)
	g.dev.changed()
}
