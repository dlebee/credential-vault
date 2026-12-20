package supervisor

import "time"

// DefaultBackoff is the delay before the first restart of a daemon.
const DefaultBackoff = 200 * time.Millisecond

// MaxBackoff is the longest a restart is delayed. Longer configured values
// are brought down to this cap.
const MaxBackoff = 30 * time.Second

// nextBackoff returns the delay that follows cur, doubling until max.
// A non-positive cur, or a cur already at max, yields max.
func nextBackoff(cur, max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	if cur <= 0 || cur >= max || cur > max/2 {
		return max
	}
	return cur * 2
}
