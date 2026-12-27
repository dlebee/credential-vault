package channels

import "time"

// SetFirstDataTimeout sets how long a plain tcp connection to s may stay
// silent.
func (s *Service) SetFirstDataTimeout(d time.Duration) {
	s.mu.Lock()
	s.firstData = d
	s.mu.Unlock()
}
