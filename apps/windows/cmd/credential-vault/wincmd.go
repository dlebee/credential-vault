package main

import (
	"math"
	"strconv"
	"strings"
)

// WindowCommand is one thing a page may ask of its window. Commands never
// reach the bridge or the engine.
type WindowCommand struct {
	Name string
	Args []float64
}

// buddyArgs is the number of arguments each of the buddy's commands takes.
var buddyArgs = map[string]int{
	"hideBuddy":   0, // the buddy's close button
	"moveBuddy":   2, // dx:dy, drag by the buddy's header, in screen points
	"buddySize":   2, // w:h, the card's size, so the panel fits it
	"buddyBubble": 3, // w:h:pill width, the reminder bubble is out
}

// ParseWindowCommand checks msg against the fixed list of commands the
// window it came from may send. Both windows may send "openMain". The main
// window may also send its theme:
//
//	theme:light, theme:dark                the theme the user picked
//	theme:system:light, theme:system:dark  "Match the Mac", as it resolved
//
// The buddy may also send the commands in buddyArgs, within their limits.
// Anything else is refused.
func ParseWindowCommand(fromBuddy bool, msg string) (WindowCommand, bool) {
	none := WindowCommand{}
	if msg == "openMain" {
		return WindowCommand{Name: msg}, true
	}
	if !fromBuddy {
		switch msg {
		case "theme:light", "theme:dark", "theme:system:light", "theme:system:dark":
			return WindowCommand{Name: msg}, true
		}
		return none, false
	}
	parts := strings.Split(msg, ":")
	n, ok := buddyArgs[parts[0]]
	if !ok || len(parts) != n+1 {
		return none, false
	}
	cmd := WindowCommand{Name: parts[0]}
	for _, p := range parts[1:] {
		v, err := strconv.ParseFloat(p, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return none, false
		}
		cmd.Args = append(cmd.Args, v)
	}
	a := cmd.Args
	size := func() bool { return a[0] >= 60 && a[0] <= 600 && a[1] >= 40 && a[1] <= 1200 }
	switch cmd.Name {
	case "moveBuddy":
		ok = math.Abs(a[0]) <= 2000 && math.Abs(a[1]) <= 2000
	case "buddySize":
		ok = size()
	case "buddyBubble":
		ok = size() && a[2] >= 40 && a[2] <= a[0]
	}
	if !ok {
		return none, false
	}
	return cmd, true
}
