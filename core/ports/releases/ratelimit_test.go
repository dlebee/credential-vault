package releases

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestGitHubRateLimit(t *testing.T) {
	t.Parallel()
	reset := time.Now().Add(40 * time.Minute).Truncate(time.Second)
	unix := strconv.FormatInt(reset.Unix(), 10)
	for _, tc := range []struct {
		name    string
		status  int
		headers map[string]string
		limited bool
		reset   bool
	}{
		{"403 used up", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": unix}, true, true},
		{"429 used up", 429, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": unix}, true, true},
		{"retry after seconds", 403, map[string]string{"Retry-After": "2400"}, true, true},
		{"retry after date", 429, map[string]string{"Retry-After": reset.UTC().Format(http.TimeFormat)}, true, true},
		{"no reset time", 403, map[string]string{"X-RateLimit-Remaining": "0"}, true, false},
		{"reset in the past", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1"}, true, false},
		{"plain 403", 403, map[string]string{"X-RateLimit-Remaining": "12", "X-RateLimit-Reset": unix}, false, false},
		{"server error", 500, map[string]string{"X-RateLimit-Remaining": "0"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for k, v := range tc.headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			g := &GitHub{BaseURL: srv.URL, Client: srv.Client(), ExpectedIDs: map[string]int64{"acme/widgets": 1}}
			_, err := g.Get(context.Background(), Repo{Owner: "acme", Name: "widgets"}, "v1.0.0")
			var limit *RateLimitError
			if errors.As(err, &limit) != tc.limited {
				t.Fatalf("limited %v, want %v: %v", !tc.limited, tc.limited, err)
			}
			if !tc.limited {
				if err == nil {
					t.Fatal("no error")
				}
				return
			}
			if limit.Reset.IsZero() == tc.reset {
				t.Fatalf("reset %v", limit.Reset)
			}
			if tc.reset {
				if d := limit.Reset.Sub(reset); d < -5*time.Second || d > 5*time.Second {
					t.Fatalf("reset %v, want about %v", limit.Reset, reset)
				}
			}
		})
	}
}

func TestRateLimitErrorText(t *testing.T) {
	t.Parallel()
	const start = "GitHub is limiting requests from your network. "
	at := time.Date(2026, 12, 21, 20, 1, 30, 0, time.Local)
	if got := (&RateLimitError{Reset: at}).Error(); got != start+"Try again after 8:02 PM." {
		t.Fatal(got)
	}
	if got := (&RateLimitError{Reset: at.Add(30 * time.Second)}).Error(); got != start+"Try again after 8:02 PM." {
		t.Fatal(got)
	}
	if got := (&RateLimitError{}).Error(); !strings.HasSuffix(got, "Try again later.") {
		t.Fatal(got)
	}
}
