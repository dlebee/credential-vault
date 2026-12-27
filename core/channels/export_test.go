package channels

import "time"

// SetFirstDataTimeout sets how long a plain tcp connection to s may stay
// silent.
func (s *Service) SetFirstDataTimeout(d time.Duration) {
	s.mu.Lock()
	s.firstData = d
	s.mu.Unlock()
}

// SetRefusalsPerChannel sets how many refusals one channel answers at once
// and returns the value it had.
func SetRefusalsPerChannel(n int) int {
	old := refusalsPerChannel
	refusalsPerChannel = n
	return old
}
