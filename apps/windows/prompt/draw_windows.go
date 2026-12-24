//go:build windows

package prompt

import (
	"bytes"
	"fmt"
	"image/color"
	"image/png"
	"math"
	"unsafe"

	"github.com/dlebee/credential-vault/apps/windows/icon"
)

// How the windows look: the Mac's (apps/macos/native/prompt), drawn here into
// pictures with smooth corners, which Windows' own drawing does not have.

// rgb is 0xRRGGBB.
type rgb uint32

// ref is the colour as Windows wants it, 0xBBGGRR.
func (c rgb) ref() uintptr { return uintptr(c&0xff<<16 | c&0xff00 | c>>16) }

// mix is c with part of over on it.
func (c rgb) mix(over rgb, part float64) rgb {
	one := func(shift int) rgb {
		a, b := float64(c>>shift&0xff), float64(over>>shift&0xff)
		return rgb(a+(b-a)*part+0.5) << shift
	}
	return one(16) | one(8) | one(0)
}

type picture struct {
	w, h int32
	px   []rgb
}

func newPicture(w, h int32, fill rgb) *picture {
	p := &picture{w, h, make([]rgb, max(w*h, 0))}
	for i := range p.px {
		p.px[i] = fill
	}
	return p
}

func (p *picture) blend(x, y int32, c rgb, part float64) {
	if x >= 0 && y >= 0 && x < p.w && y < p.h && part > 0 {
		at := &p.px[y*p.w+x]
		*at = at.mix(c, min(part, 1))
	}
}

// round fills a rectangle with round corners.
func (p *picture) round(l, t, r, b, radius float64, c rgb) {
	cx, cy, hw, hh := (l+r)/2, (t+b)/2, (r-l)/2, (b-t)/2
	radius = max(radius, 0)
	for y := int32(t); y < int32(math.Ceil(b)); y++ {
		for x := int32(l); x < int32(math.Ceil(r)); x++ {
			dx := math.Abs(float64(x)+0.5-cx) - hw + radius
			dy := math.Abs(float64(y)+0.5-cy) - hh + radius
			away := math.Hypot(max(dx, 0), max(dy, 0)) + min(max(dx, dy), 0) - radius
			p.blend(x, y, c, 0.5-away)
		}
	}
}

// box is round with a line of the given width inside its edge.
func (p *picture) box(r rect, radius, line float64, fill, stroke rgb) {
	a, b, c, d := float64(r.L), float64(r.T), float64(r.R), float64(r.B)
	p.round(a, b, c, d, radius, stroke)
	p.round(a+line, b+line, c-line, d-line, radius-line, fill)
}

// stroke draws a line with round ends.
func (p *picture) stroke(x1, y1, x2, y2, width float64, c rgb) {
	dx, dy := x2-x1, y2-y1
	for y := int32(min(y1, y2) - width); y <= int32(max(y1, y2)+width); y++ {
		for x := int32(min(x1, x2) - width); x <= int32(max(x1, x2)+width); x++ {
			px, py := float64(x)+0.5-x1, float64(y)+0.5-y1
			at := min(max((px*dx+py*dy)/(dx*dx+dy*dy), 0), 1)
			p.blend(x, y, c, 0.5-(math.Hypot(px-at*dx, py-at*dy)-width/2))
		}
	}
}

// stamp draws a PNG, made smaller to size.
func (p *picture) stamp(data []byte, left, top, size int32) {
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return
	}
	b := img.Bounds()
	const n = 6 // samples each way
	for y := range size {
		for x := range size {
			var r, g, bl, a float64
			for s := range int32(n * n) {
				sx := (float64(x) + (float64(s%n)+0.5)/n) / float64(size) * float64(b.Dx())
				sy := (float64(y) + (float64(s/n)+0.5)/n) / float64(size) * float64(b.Dy())
				c := color.NRGBAModel.Convert(img.At(b.Min.X+int(sx), b.Min.Y+int(sy))).(color.NRGBA)
				part := float64(c.A)
				r, g, bl, a = r+float64(c.R)*part, g+float64(c.G)*part, bl+float64(c.B)*part, a+part
			}
			if a > 0 {
				p.blend(left+x, top+y, rgb(r/a+0.5)<<16|rgb(g/a+0.5)<<8|rgb(bl/a+0.5), a/(255*n*n))
			}
		}
	}
}

// show puts the picture on a device context.
func (p *picture) show(dc uintptr, x, y int32) {
	if p == nil || len(p.px) == 0 {
		return
	}
	head := struct {
		Size          uint32
		W, H          int32
		Planes, Bits  uint16
		Comp, Image   uint32
		XP, YP        int32
		Used, Matters uint32
	}{Size: 40, W: p.w, H: -p.h, Planes: 1, Bits: 32}
	_, _, _ = pSetPixels.Call(dc, uintptr(x), uintptr(y), uintptr(p.w), uintptr(p.h), 0, 0, 0, uintptr(p.h),
		uintptr(unsafe.Pointer(&p.px[0])), uintptr(unsafe.Pointer(&head)), 0)
}

func (d *dialog) scale(n float64) float64 { return n * float64(d.dpi) / 96 }

func (d *dialog) brush(c rgb) uintptr {
	b, ok := d.brushes[c]
	if !ok {
		b, _, _ = pSolidBrush.Call(c.ref())
		d.brushes[c] = b
	}
	return b
}

// colors are a control's text and what is behind it.
func (d *dialog) colors(c *control) (ink, back rgb) {
	t := d.theme
	switch c.kind {
	case kApp, kSub, kText, kSmall, kLabel, kDrawn:
		return t.muted, t.surface
	case kAccent:
		return t.accent, t.surface
	case kNotice:
		return t.warning, t.warnSoft
	case kField, kArea, kList:
		return t.ink, t.input
	case kWords, kCode:
		return t.ink, t.code
	}
	return t.ink, t.surface
}

// paint draws what is behind the controls: the app's icon, the boxes, the
// line over the buttons and the lock.
func (d *dialog) paint() {
	if d.size.R == 0 {
		return // still being made
	}
	t := d.theme
	p := newPicture(d.size.R, d.size.B, t.surface)
	p.stamp(d.icon, d.px(pad), d.px(pad), d.px(iconSize))
	focus, _, _ := pGetFocus.Call()
	for _, c := range d.items {
		if c.box == (rect{}) {
			continue
		}
		_, fill := d.colors(c)
		stroke, line, radius := t.line, 1.0, 8.0
		switch c.kind {
		case kNotice:
			stroke = t.warnLine
		case kList:
			radius = 6
		case kField, kArea:
			stroke, radius = t.strong, 6
			if c.hwnd == focus {
				stroke, line = t.focus, 2
			}
		}
		p.box(c.box, d.scale(radius), max(math.Round(d.scale(line)), 1), fill, stroke)
	}
	p.round(0, float64(d.ruler), float64(p.w), float64(d.ruler+max(d.px(1), 1)), 0, t.line)
	a := t.accent
	p.stamp(icon.PNG(icon.Name(false, 0), color.RGBA{uint8(a >> 16), uint8(a >> 8), uint8(a), 255}, int(d.px(16))),
		d.lock.L, d.lock.T, d.px(16))
	d.art = p
}

const disabled = 0.45 // .btn[disabled] in ui/src/styles.css

func (d *dialog) drawButton(c *control, it *drawItem) {
	const pressed, off, focused, noCues = 0x1, 0x4, 0x10, 0x200
	t := d.theme
	fill, line, ink := t.surface, t.surface, t.muted
	down := it.State&pressed != 0
	switch c.look {
	case primary:
		fill, ink = t.accent, t.onAccent
		if down {
			fill = fill.mix(0, 0.18)
		}
		line = fill
	case secondary:
		fill, line, ink = t.raised, t.strong, t.ink
		if down {
			fill = t.line
		}
	case quiet:
		if down {
			fill, line, ink = t.raised, t.raised, t.ink
		}
	}
	if it.State&off != 0 {
		fill, line = t.surface.mix(fill, disabled), t.surface.mix(line, disabled)
		ink = fill.mix(ink, disabled)
	}
	r := rect{0, 0, it.Rect.R - it.Rect.L, it.Rect.B - it.Rect.T}
	p := newPicture(r.R, r.B, t.surface)
	one := max(math.Round(d.scale(1)), 1)
	p.box(r, d.scale(6), one, fill, line)
	if it.State&focused != 0 && it.State&noCues == 0 {
		in := int32(one) * 2
		if c.look == primary {
			p.box(rect{in, in, r.R - in, r.B - in}, d.scale(4), one, fill, ink)
		} else {
			p.box(r, d.scale(6), 2*one, fill, t.focus)
		}
	}
	p.show(it.DC, it.Rect.L, it.Rect.T)
	d.write(it.DC, c.text, kButton, ink, it.Rect, dtCenter|dtMiddle|dtSingle)
}

// drawCheck draws a check box. Windows' own takes no colour for its text, and
// writes it in black on a dark window.
func (d *dialog) drawCheck(c *control, n *customDraw) {
	const off, focused, noCues = 0x4, 0x10, 0x100
	t := d.theme
	r := n.Rect
	w, h := r.R-r.L, r.B-r.T
	p := newPicture(w, h, t.surface)
	side := d.px(16)
	top := (h - side) / 2
	box := rect{0, top, side, top + side}
	one := max(math.Round(d.scale(1)), 1)
	fill, line, ink := t.input, t.strong, t.ink
	if n.State&off != 0 {
		line, ink = t.surface.mix(line, disabled), t.surface.mix(ink, disabled)
	}
	if d.checked(c) {
		p.box(box, d.scale(4), one, t.accent, t.accent)
		at := func(v float64) float64 { return d.scale(v) }
		y := float64(top)
		p.stroke(at(4), y+at(8.3), at(6.9), y+at(11.2), at(1.8), t.onAccent)
		p.stroke(at(6.9), y+at(11.2), at(12), y+at(5.2), at(1.8), t.onAccent)
	} else {
		p.box(box, d.scale(4), one, fill, line)
	}
	text := d.measure(c.text, d.fonts[kCheck], w-d.px(24))
	above := max((h-text)/2, 0)
	if n.State&focused != 0 && n.State&noCues == 0 {
		// Around the words, in what is left beside the box.
		right := min(d.px(24)+d.textWidth(c.text, d.fonts[kCheck])+d.px(6), w)
		p.box(rect{d.px(20), 0, right, h}, d.scale(4), one, t.surface, t.focus)
	}
	p.show(n.DC, r.L, r.T)
	d.write(n.DC, c.text, kCheck, ink, rect{r.L + d.px(24), r.T + above, r.R, r.B}, dtWrap)
}

// drawWords draws the recovery words in three columns, each read downwards.
func (d *dialog) drawWords(c *control, it *drawItem) {
	r := it.Rect
	ink, back := d.colors(c)
	newPicture(r.R-r.L, r.B-r.T, back).show(it.DC, r.L, r.T)
	const rows = 4
	wide := (r.R - r.L) / 3
	for i, word := range c.words {
		x, y := r.L+int32(i/rows)*wide, r.T+int32(i%rows)*d.px(22)
		d.write(it.DC, fmt.Sprintf("%d.", i+1), kSub, d.theme.muted, rect{x, y, x + d.px(26), y + d.px(22)}, dtRight|dtMiddle|dtSingle)
		d.write(it.DC, word, kWords, ink, rect{x + d.px(34), y, x + wide, y + d.px(22)}, dtMiddle|dtSingle)
	}
}

func (d *dialog) write(dc uintptr, text string, font kind, ink rgb, r rect, how uintptr) {
	_, _, _ = pSetBkMode.Call(dc, 1)
	_, _, _ = pSetTextColor.Call(dc, ink.ref())
	old, _, _ := pSelectObject.Call(dc, d.fonts[font])
	_, _, _ = pDrawText.Call(dc, ptr(w16(text)), ^uintptr(0), uintptr(unsafe.Pointer(&r)), how|dtNoPrefix)
	_, _, _ = pSelectObject.Call(dc, old)
}
