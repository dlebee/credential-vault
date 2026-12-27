package whp

import (
	"strings"
	"testing"
	"time"
)

// endless is a reply that never ends: one JSON string without a close.
type endless struct{ n int }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	if e.n == 0 && len(p) > 0 {
		copy(p, `{"x":"`)
	}
	e.n += len(p)
	return len(p), nil
}

// A guest that answers status with a reply that never ends is cut off.
func TestStatusReplyIsCapped(t *testing.T) {
	src := &endless{}
	done := make(chan error, 1)
	go func() {
		_, err := readStatus(src)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("an endless reply was taken as a status")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still reading an endless reply")
	}
	if src.n > statusMax+64<<10 {
		t.Fatalf("read %d bytes of a reply capped at %d", src.n, statusMax)
	}
	st, err := readStatus(strings.NewReader(`{"unlocked":true}` + "\n"))
	if err != nil || !st.Unlocked {
		t.Fatalf("status %+v, %v", st, err)
	}
}
