package releases

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// RateLimitError means GitHub refused a request because this network has
// used up its allowance (60 an hour without an account). Its text is shown
// to the person as it is.
type RateLimitError struct {
	// Reset is when requests work again. Zero when GitHub did not say.
	Reset time.Time
}

func (e *RateLimitError) Error() string {
	const msg = "GitHub is limiting requests from your network. "
	if e.Reset.IsZero() {
		return msg + "Try again later."
	}
	// Up to the next whole minute, so the time shown is never too early.
	at := e.Reset.Add(time.Minute - time.Nanosecond).Truncate(time.Minute)
	return msg + "Try again after " + at.Local().Format("3:04 PM") + "."
}

// rateLimit returns the error for a rate-limited response, or nil when the
// response is something else. A plain 403 is not a rate limit.
func rateLimit(status int, h http.Header, now time.Time) *RateLimitError {
	if status != http.StatusForbidden && status != http.StatusTooManyRequests {
		return nil
	}
	retry := strings.TrimSpace(h.Get("Retry-After"))
	if retry == "" && strings.TrimSpace(h.Get("X-RateLimit-Remaining")) != "0" {
		return nil
	}
	var reset time.Time
	if secs, err := strconv.ParseInt(retry, 10, 32); err == nil {
		reset = now.Add(time.Duration(secs) * time.Second)
	} else if t, err := http.ParseTime(retry); err == nil {
		reset = t
	} else if unix, err := strconv.ParseInt(strings.TrimSpace(h.Get("X-RateLimit-Reset")), 10, 64); err == nil {
		reset = time.Unix(unix, 0)
	}
	// Only a clock time is shown, so a time past or over a day away is no use.
	if reset.Before(now) || reset.After(now.Add(24*time.Hour)) {
		reset = time.Time{}
	}
	return &RateLimitError{Reset: reset}
}
