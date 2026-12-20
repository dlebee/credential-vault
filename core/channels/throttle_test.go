package channels

import (
	"testing"
	"time"
)

// Repeated refusals of one kind on one channel are written once per
// refuseEvery, and the next entry carries how many were skipped.
func TestRefusalThrottle(t *testing.T) {
	old := refuseEvery
	refuseEvery = 50 * time.Millisecond
	defer func() { refuseEvery = old }()
	s := &Service{}
	if w, _ := s.throttleRefuse("a\x00dial"); !w {
		t.Fatal("first refusal not written")
	}
	for i := 0; i < 5; i++ {
		if w, _ := s.throttleRefuse("a\x00dial"); w {
			t.Fatal("repeat written inside the window")
		}
	}
	if w, _ := s.throttleRefuse("a\x00busy"); !w {
		t.Fatal("another reason is throttled with the first")
	}
	time.Sleep(60 * time.Millisecond)
	if w, missed := s.throttleRefuse("a\x00dial"); !w || missed != 5 {
		t.Fatalf("after the window: write=%v missed=%d", w, missed)
	}
}
