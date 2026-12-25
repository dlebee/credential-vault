// Package icon draws the app's lock.
package icon

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
	"strconv"
	"strings"
)

// The tray's lock, as the Mac's menu bar draws it (apps/macos/app/menuicon.go),
// drawn here into a picture: closed when every vault is locked, open and
// filled to a level while one is open.
const (
	menuLoop   = "M22 26V16a10 10 0 0 1 20 0V26"
	menuBody   = "M52.12 35.5H43.96A3.5 3.5 0 0 0 37.455 33.27L32 42.9L26.545 33.27A3.5 3.5 0 0 0 20.455 36.73L28.955 51.73A3.5 3.5 0 0 0 35.045 51.73L38.29 46H52.51A21 21 0 1 1 52.12 35.5Z"
	menuLevels = 16
)

type pt struct{ x, y float64 }

// Name names one picture; PNG draws it. Two that look the same are
// equal, so the tray changes only when it must.
func Name(open bool, level float64) string {
	if !open {
		return "locked"
	}
	return "open" + strconv.Itoa(int(min(max(level, 0), 1)*menuLevels+0.999))
}

// PNG draws a Name in ink.
func PNG(icon string, ink color.RGBA, size int) []byte {
	level, open := strings.CutPrefix(icon, "open")
	step, _ := strconv.Atoi(level)
	body, loop := flatten(menuBody), flatten(menuLoop)
	if open {
		sin, cos := math.Sincos(23 * math.Pi / 180)
		for i, p := range loop {
			x, y := p.x-42, p.y-20
			loop[i] = pt{42 + x*cos - y*sin, 20 + x*sin + y*cos - 5}
		}
	}
	top := 62.5 - 42*float64(step)/menuLevels
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const n = 4 // samples each way
	for py := range size {
		for px := range size {
			sum := 0.0
			for s := range n * n {
				p := pt{(float64(px)+(float64(s%n)+.5)/n)*72/float64(size) - 4, (float64(py)+(float64(s/n)+.5)/n)*72/float64(size) - 8}
				switch {
				case near(loop, p, 3.4):
					sum++
				case inside(body, p) && (!open || p.y >= top):
					sum++
				case inside(body, p):
					sum += 0.35
				}
			}
			img.SetNRGBA(px, py, color.NRGBA{ink.R, ink.G, ink.B, uint8(sum / (n * n) * 255)})
		}
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	return b.Bytes()
}

func inside(poly []pt, p pt) bool {
	in := false
	for i, j := 0, len(poly)-1; i < len(poly); j, i = i, i+1 {
		a, b := poly[i], poly[j]
		if (a.y > p.y) != (b.y > p.y) && p.x < (b.x-a.x)*(p.y-a.y)/(b.y-a.y)+a.x {
			in = !in
		}
	}
	return in
}

func near(line []pt, p pt, d float64) bool {
	for i := 1; i < len(line); i++ {
		a, b := line[i-1], line[i]
		dx, dy := b.x-a.x, b.y-a.y
		t := 0.0
		if l := dx*dx + dy*dy; l > 0 {
			t = min(max(((p.x-a.x)*dx+(p.y-a.y)*dy)/l, 0), 1)
		}
		if math.Hypot(p.x-a.x-t*dx, p.y-a.y-t*dy) <= d {
			return true
		}
	}
	return false
}

// flatten turns the few SVG path commands above into points.
func flatten(path string) (out []pt) {
	var cur pt
	for i := 0; i < len(path); {
		cmd := path[i]
		j := i + 1
		for j < len(path) && !strings.ContainsRune("MHVLAaZ", rune(path[j])) {
			j++
		}
		var v []float64
		for _, f := range strings.Fields(path[i+1 : j]) {
			x, _ := strconv.ParseFloat(f, 64)
			v = append(v, x)
		}
		i = j
		switch cmd {
		case 'M', 'L':
			cur = pt{v[0], v[1]}
		case 'H':
			cur.x = v[0]
		case 'V':
			cur.y = v[0]
		case 'A', 'a':
			to := pt{v[5], v[6]}
			if cmd == 'a' {
				to = pt{cur.x + to.x, cur.y + to.y}
			}
			out = append(out, arc(cur, to, v[0], v[3] != 0, v[4] != 0)...)
			cur = to
		case 'Z':
			continue
		}
		out = append(out, cur)
	}
	return out
}

// arc is a circle's arc from a to b.
func arc(a, b pt, r float64, large, sweep bool) (out []pt) {
	d := math.Hypot(b.x-a.x, b.y-a.y)
	h := math.Sqrt(max(r*r-d*d/4, 0))
	if large == sweep {
		h = -h
	}
	c := pt{(a.x+b.x)/2 - h*(b.y-a.y)/d, (a.y+b.y)/2 + h*(b.x-a.x)/d}
	from, to := math.Atan2(a.y-c.y, a.x-c.x), math.Atan2(b.y-c.y, b.x-c.x)
	if sweep && to < from {
		to += 2 * math.Pi
	} else if !sweep && to > from {
		to -= 2 * math.Pi
	}
	const n = 24
	for i := 1; i < n; i++ {
		s, k := math.Sincos(from + (to-from)*float64(i)/n)
		out = append(out, pt{c.x + r*k, c.y + r*s})
	}
	return out
}
