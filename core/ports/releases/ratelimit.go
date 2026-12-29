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
	// usedUp means the allowance is spent, so a signed-in request would
	// still work. False for GitHub's "slow down" (Retry-After alone).
	usedUp bool
	// openVault means an open vault with a GitHub sign-in would have
	// helped, and none answered.
	openVault bool
}

func (e *RateLimitError) Error() string {
	msg := "GitHub is limiting requests from your network. Try again "
	if e.Reset.IsZero() {
		msg += "later"
	} else {
		// Up to the next whole minute, so the time shown is never too early.
		at := e.Reset.Add(time.Minute - time.Nanosecond).Truncate(time.Minute)
		msg += "after " + at.Local().Format("3:04 PM")
	}
	msg += "."
	if e.openVault {
		msg += " To use your own, higher limit, add the GitHub CLI plugin to a vault and sign in there. It works while that vault is open and the plugin's \"gh in Terminal\" switch is on."
	}
	return msg
}

// rateLimit returns the error for a rate-limited response, or nil when the
// response is something else. A plain 403 is not a rate limit.
func rateLimit(status int, h http.Header, now time.Time) *RateLimitError {
	if status != http.StatusForbidden && status != http.StatusTooManyRequests {
		return nil
	}
	retry := strings.TrimSpace(h.Get("Retry-After"))
	usedUp := strings.TrimSpace(h.Get("X-RateLimit-Remaining")) == "0"
	if retry == "" && !usedUp {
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
	return &RateLimitError{Reset: reset, usedUp: usedUp}
}
