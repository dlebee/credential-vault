package engine

import "testing"

// Nothing of a sign-in is kept once it is over.
func TestKevasoSSHEnds(t *testing.T) {
	var s kevasoSSHStarted
	ended := 0
	s.until(func() { ended++ })
	s.close()
	s.close()
	if ended != 1 || len(s.ways) != 0 {
		t.Fatalf("ended %d times, %d kept", ended, len(s.ways))
	}
	if s.until(func() { ended++ }); ended != 2 || len(s.ways) != 0 {
		t.Fatalf("one that came late: %d, %d kept", ended, len(s.ways))
	}
}
