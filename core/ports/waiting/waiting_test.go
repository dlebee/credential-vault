package waiting

import "testing"

func TestNotifySubscribe(t *testing.T) {
	n := 0
	stop := Subscribe(func() { n++ })
	Notify()
	Notify()
	stop()
	Notify()
	if n != 2 {
		t.Fatalf("got %d notifications, want 2", n)
	}
	Subscribe(nil)() // a nil listener is ignored
	Notify()
}
