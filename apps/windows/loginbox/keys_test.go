package loginbox

import (
	"reflect"
	"testing"
)

func TestKeys(t *testing.T) {
	for c := rune(' '); c < 0x7f; c++ {
		if typed(c) == nil {
			t.Errorf("%q cannot be typed", c)
		}
	}
	for c, want := range map[rune][][2]uint32{
		'a': {{30, 1}, {30, 0}}, 'M': {{42, 1}, {50, 1}, {50, 0}, {42, 0}}, '/': {{53, 1}, {53, 0}},
		'@': {{42, 1}, {3, 1}, {3, 0}, {42, 0}}, '=': {{13, 1}, {13, 0}}, '}': {{42, 1}, {27, 1}, {27, 0}, {42, 0}}, 'é': nil,
		'`': {{41, 1}, {41, 0}}, '\'': {{40, 1}, {40, 0}},
	} {
		if got := typed(c); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %v, want %v", c, got, want)
		}
	}
	if got := pressed('V', false, true, false); !reflect.DeepEqual(got, [][2]uint32{{125, 1}, {47, 1}, {47, 0}, {125, 0}}) {
		t.Errorf("Ctrl+V: %v", got)
	}
	if got := pressed('Q', false, true, true); got != nil {
		t.Errorf("AltGr+Q is a character: %v", got)
	}
	if got := pressed(0x09, true, false, false); !reflect.DeepEqual(got, [][2]uint32{{42, 1}, {15, 1}, {15, 0}, {42, 0}}) {
		t.Errorf("Shift+Tab: %v", got)
	}
}
