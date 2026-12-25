package loginbox

// The browser's VM has a US keyboard. A person's own keyboard may be another
// one, so what is typed is sent as the US keys that give the same character;
// Windows has already worked out which character it is.

// usKeys is the Linux key code of every character on a US keyboard.
var usKeys = func() map[rune]stroke {
	m := map[rune]stroke{' ': {57, false}}
	for code, row := range map[uint32][2]string{
		2:  {"1234567890-=", "!@#$%^&*()_+"},
		16: {"qwertyuiop[]", "QWERTYUIOP{}"},
		30: {"asdfghjkl;'`", "ASDFGHJKL:\"~"},
		43: {"\\zxcvbnm,./", "|ZXCVBNM<>?"},
	} {
		for shift, chars := range row {
			for i, c := range chars {
				m[c] = stroke{code + uint32(i), shift == 1}
			}
		}
	}
	return m
}()

type stroke struct {
	code  uint32
	shift bool
}

// Windows' virtual keys that make no character, as Linux key codes.
var plainKeys = map[uint32]uint32{
	0x08: 14, 0x09: 15, 0x0d: 28, 0x1b: 1, // Backspace, Tab, Enter, Esc
	0x21: 104, 0x22: 109, 0x23: 107, 0x24: 102, // Page Up, Page Down, End, Home
	0x25: 105, 0x26: 103, 0x27: 106, 0x28: 108, 0x2d: 110, 0x2e: 111, // arrows, Insert, Delete
	0x70: 59, 0x71: 60, 0x72: 61, 0x73: 62, 0x74: 63, 0x75: 64, 0x76: 65, 0x77: 66, 0x78: 67, 0x79: 68, 0x7a: 87, 0x7b: 88, // F1 to F12
}

const (
	keyShift = 42
	keyAlt   = 56
	// keyCtrl is Control for the guest: its image swaps the Windows (or
	// Command) key and Control, for people on a Mac.
	keyCtrl = 125
)

// press is one key with what is held down, as key events: code and 1 for down.
func press(code uint32, shift, ctrl, alt bool) (out [][2]uint32) {
	var held []uint32
	for _, m := range []struct {
		on   bool
		code uint32
	}{{ctrl, keyCtrl}, {alt, keyAlt}, {shift, keyShift}} {
		if m.on {
			held = append(held, m.code)
		}
	}
	for _, c := range held {
		out = append(out, [2]uint32{c, 1})
	}
	out = append(out, [2]uint32{code, 1}, [2]uint32{code, 0})
	for i := len(held) - 1; i >= 0; i-- {
		out = append(out, [2]uint32{held[i], 0})
	}
	return out
}

// typed is a character as key events, or nil when a US keyboard has none.
func typed(c rune) [][2]uint32 {
	s, ok := usKeys[c]
	if !ok {
		return nil
	}
	return press(s.code, s.shift, false, false)
}

// pressed is a key press that makes no character: a plain key, or a letter or
// digit held with Control.
func pressed(vk uint32, shift, ctrl, alt bool) [][2]uint32 {
	if code, ok := plainKeys[vk]; ok {
		return press(code, shift, ctrl, alt)
	}
	if ctrl && !alt { // Control with Alt is AltGr: a character
		c := rune(vk)
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if vk >= '0' && vk <= '9' || vk >= 'A' && vk <= 'Z' {
			return press(usKeys[c].code, shift, true, false)
		}
	}
	return nil
}
