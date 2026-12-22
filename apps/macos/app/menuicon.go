package main

import "fmt"

// The logo for the menu bar: thicker and joined, so it reads at 18 points.
// The page draws the full one (ui/src/lock.jsx).
const (
	menuLoop = "M22 26V16a10 10 0 0 1 20 0V26"
	menuBody = "M52.12 35.5H43.96A3.5 3.5 0 0 0 37.455 33.27L32 42.9L26.545 33.27A3.5 3.5 0 0 0 20.455 36.73L28.955 51.73A3.5 3.5 0 0 0 35.045 51.73L38.29 46H52.51A21 21 0 1 1 52.12 35.5Z"
)

// menuLevels is how many steps the water has: a new image is drawn only when
// the level moves by one.
const menuLevels = 16

// MenuIcon draws the menu bar lock as an SVG for a template image, which
// macOS colors itself: closed and solid when every vault is locked, open and
// filled to level (0 to 1) while one is open.
func MenuIcon(open bool, level float64) string {
	if !open {
		return menuIcon(0, 0, 1)
	}
	return menuIcon(1, 1, level)
}

// MenuFrames is the short move played before the icon settles: the loop
// swings open, or snaps shut.
func MenuFrames(open bool, level float64) []string {
	if open {
		return []string{
			menuIcon(0.5, 0, level), menuIcon(1.2, 0, level), menuIcon(1.2, 0.35, level), menuIcon(1, 0.8, level),
			menuIcon(1, 1.2, level), menuIcon(1, 1.25, level), menuIcon(1, 1.1, level),
		}
	}
	return []string{menuIcon(1, 0.5, 0), menuIcon(1, 0, 0), menuIcon(0.3, 0, 0)}
}

// menuIcon draws the lock with its loop lifted and swung by 0 (shut) to 1
// (open), and a little past it while it moves.
func menuIcon(lift, swing, level float64) string {
	step := int(min(max(level, 0), 1)*menuLevels + 0.999)
	y := 62.5 - 42*float64(step)/menuLevels
	return `<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="-4 -8 72 72">` +
		`<defs><clipPath id="w"><rect x="0" y="` + fmt.Sprintf("%.1f", y) + `" width="64" height="64"/></clipPath></defs>` +
		`<g transform="` + fmt.Sprintf("translate(0 %.1f) rotate(%.1f 42 20)", -5*lift, 23*swing) + `">` +
		`<path d="` + menuLoop + `" fill="none" stroke="#000" stroke-width="6"/></g>` +
		`<path d="` + menuBody + `" fill="#000" fill-opacity="0.35"/>` +
		`<path d="` + menuBody + `" fill="#000" clip-path="url(#w)"/></svg>`
}
