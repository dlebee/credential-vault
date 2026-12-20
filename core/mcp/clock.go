package mcp

import "time"

// Clock is the time source for pairing timestamps and last-used updates.
// Tests inject a fake clock so they do not sleep.
type Clock interface {
	Now() time.Time
}

// WallClock is the process clock.
var WallClock Clock = wallClock{}

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }
