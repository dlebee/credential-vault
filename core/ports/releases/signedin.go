package releases

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// releasePath matches the only API paths this package asks for: a
// repository and its releases, by name, or by id after GitHub's redirects
// and in its page links.
var releasePath = regexp.MustCompile(`^/(repos/[^/]+/[^/]+|repositories/[0-9]+)(/releases)?$`)

// signedInOnly passes on release lookups to api.github.com and refuses
// everything else, redirects included.
type signedInOnly struct{ next http.RoundTripper }

func (s signedInOnly) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL
	if req.Method != http.MethodGet || !publicAPI(u) || !releasePath.MatchString(u.EscapedPath()) {
		return nil, fmt.Errorf("releases: %s %s is not a release lookup", req.Method, u.Redacted())
	}
	return s.next.RoundTrip(req)
}

func publicAPI(u *url.URL) bool {
	return u.Scheme == "https" && strings.EqualFold(u.Host, "api.github.com") && u.User == nil
}

// signedIn repeats a rate-limited API request through g.SignedIn's routes
// and returns the first good answer, or nil. The answer is only another
// copy of GitHub's: the caller checks it like the anonymous one.
func (g *GitHub) signedIn(ctx context.Context, base *url.URL, raw string, limit *RateLimitError) *http.Response {
	if !limit.usedUp || g.SignedIn == nil || !publicAPI(base) {
		return nil
	}
	limit.openVault = true // unless one answers now
	for _, route := range g.SignedIn() {
		req, err := newRequest(ctx, raw, false)
		if err != nil {
			return nil
		}
		c := g.httpClient(base, false)
		c.Transport = signedInOnly{route}
		c.Jar = nil
		resp, err := c.Do(req)
		if err != nil {
			continue
		}
		if resp.StatusCode == http.StatusOK {
			return resp
		}
		discard(resp)
	}
	return nil
}
