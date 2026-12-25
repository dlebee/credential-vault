//go:build windows

package whp

import (
	"testing"
	"time"
)

// The registers as Linux reads them: BCD, whatever register B says.
func TestClock(t *testing.T) {
	at := time.Date(2026, 12, 24, 20, 14, 38, 0, time.UTC)
	for r, want := range map[byte]byte{0: 0x38, 2: 0x14, 4: 0x20, 6: 0x05, 7: 0x24, 8: 0x12, 9: 0x26, 0x32: 0x20, 0xb: 0x02} {
		if got := rtcAt(r, at); got != want {
			t.Errorf("register %#x: %#x, want %#x", r, got, want)
		}
	}
}
