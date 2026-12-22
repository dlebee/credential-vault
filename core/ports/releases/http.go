package releases

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (g *GitHub) getJSON(ctx context.Context, base *url.URL, raw string, dest any) error {
	body, _, err := g.getBytes(ctx, base, raw, maxAPIBytes, false)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, dest); err != nil {
		return fmt.Errorf("releases: %s: %w", raw, err)
	}
	return nil
}

func (g *GitHub) getBytes(ctx context.Context, base *url.URL, raw string, limit int64, download bool) ([]byte, http.Header, error) {
	body, hdr, err := g.getStream(ctx, base, raw, limit, -1, download)
	if err != nil {
		return nil, nil, err
	}
	defer body.Close()
	buf, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, hdr, fmt.Errorf("releases: GET %s: %w", raw, err)
	}
	if int64(len(buf)) > limit {
		return nil, hdr, fmt.Errorf("releases: GET %s: %w", raw, ErrTooLarge)
	}
	return buf, hdr, nil
}

// getStream returns the response body. want < 0 means the body has no
// published size (an API response). want >= 0 is an asset size.
func (g *GitHub) getStream(ctx context.Context, base *url.URL, raw string, limit, want int64, download bool) (io.ReadCloser, http.Header, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("releases: url %q: %w", raw, err)
	}
	if err := vetURL(u, download, base); err != nil {
		return nil, nil, err
	}
	req, err := newRequest(ctx, raw, download)
	if err != nil {
		return nil, nil, err
	}
	resp, err := g.httpClient(base, download).Do(req)
	if err != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		return nil, nil, fmt.Errorf("releases: GET %s: %w", raw, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		discard(resp)
		return nil, resp.Header, fmt.Errorf("releases: GET %s: %w", raw, ErrNotFound)
	}
	if limit := rateLimit(resp.StatusCode, resp.Header, time.Now()); limit != nil {
		discard(resp)
		var again *http.Response
		if !download {
			again = g.signedIn(ctx, base, raw, limit)
		}
		if again == nil {
			return nil, resp.Header, fmt.Errorf("releases: GET %s: %w", raw, limit)
		}
		resp = again
	}
	if resp.StatusCode != http.StatusOK {
		slurp, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		resp.Body.Close()
		return nil, resp.Header, fmt.Errorf("releases: GET %s: status %d: %s", raw, resp.StatusCode, strings.TrimSpace(string(slurp)))
	}
	if resp.ContentLength > limit {
		discard(resp)
		return nil, resp.Header, fmt.Errorf("releases: GET %s: content length %d: %w", raw, resp.ContentLength, ErrTooLarge)
	}
	if want >= 0 && resp.ContentLength >= 0 && resp.ContentLength != want {
		discard(resp)
		return nil, resp.Header, fmt.Errorf("releases: GET %s: content length %d, published %d", raw, resp.ContentLength, want)
	}
	return &countingBody{rc: resp.Body, max: limit, want: want}, resp.Header, nil
}

func newRequest(ctx context.Context, raw string, download bool) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, fmt.Errorf("releases: request %s: %w", raw, err)
	}
	req.Header.Set("User-Agent", "credential-vault")
	if download {
		req.Header.Set("Accept", "application/octet-stream")
	} else {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	}
	return req, nil
}

func (g *GitHub) httpClient(base *url.URL, download bool) *http.Client {
	var c http.Client
	if g != nil && g.Client != nil {
		c = *g.Client
	}
	prev := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("releases: too many redirects")
		}
		if req.URL == nil {
			return fmt.Errorf("releases: redirect missing url")
		}
		if err := vetURL(req.URL, download, base); err != nil {
			return err
		}
		if prev != nil {
			return prev(req, via)
		}
		return nil
	}
	return &c
}

func vetURL(u *url.URL, download bool, base *url.URL) error {
	if u == nil {
		return fmt.Errorf("releases: %w", ErrScheme)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("releases: %s: %w", u.Redacted(), ErrScheme)
	}
	if u.Host == "" {
		return fmt.Errorf("releases: %s: missing host", u.Redacted())
	}
	if u.User != nil {
		return fmt.Errorf("releases: %s: userinfo refused", u.Redacted())
	}
	if download {
		if base != nil && strings.EqualFold(base.Hostname(), "api.github.com") {
			if !githubHost(u.Hostname()) || (u.Port() != "" && u.Port() != "443") {
				return fmt.Errorf("releases: download host %s refused", u.Host)
			}
		}
		return nil
	}
	if base != nil && hostKey(u) != hostKey(base) {
		return fmt.Errorf("releases: redirect host %s refused", u.Host)
	}
	return nil
}

func githubHost(host string) bool {
	switch strings.ToLower(host) {
	case "github.com", "api.github.com", "codeload.github.com",
		"objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return true
	default:
		return false
	}
}

func hostKey(u *url.URL) string {
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}

func nextLink(h http.Header, current string) (string, error) {
	if h == nil {
		return "", nil
	}
	link := h.Get("Link")
	if link == "" {
		return "", nil
	}
	cur, err := url.Parse(current)
	if err != nil {
		return "", fmt.Errorf("releases: current url: %w", err)
	}
	for _, part := range strings.Split(link, ",") {
		part = strings.TrimSpace(part)
		if !strings.Contains(part, `rel="next"`) && !strings.Contains(part, "rel=next") {
			continue
		}
		start := strings.IndexByte(part, '<')
		end := strings.IndexByte(part, '>')
		if start < 0 || end <= start {
			return "", fmt.Errorf("releases: link header %q is invalid", link)
		}
		ref, err := url.Parse(part[start+1 : end])
		if err != nil {
			return "", fmt.Errorf("releases: link header: %w", err)
		}
		u := cur.ResolveReference(ref)
		if err := vetURL(u, false, cur); err != nil {
			return "", err
		}
		return u.String(), nil
	}
	return "", nil
}

func discard(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
}

// countingBody stops a download that grows past the cap or the published size.
// want < 0 skips the published-size check.
type countingBody struct {
	rc   io.ReadCloser
	read int64
	max  int64
	want int64
	fail error
}

func (b *countingBody) Read(p []byte) (int, error) {
	if b.fail != nil {
		return 0, b.fail
	}
	n, err := b.rc.Read(p)
	b.read += int64(n)
	if b.read > b.max {
		b.fail = fmt.Errorf("releases: read %d bytes: %w", b.read, ErrTooLarge)
		return n, b.fail
	}
	if b.want >= 0 && b.read > b.want {
		b.fail = fmt.Errorf("releases: asset size %d, published %d", b.read, b.want)
		return n, b.fail
	}
	if err == io.EOF && b.want >= 0 && b.read != b.want {
		b.fail = fmt.Errorf("releases: asset size %d, published %d", b.read, b.want)
		return n, b.fail
	}
	return n, err
}

func (b *countingBody) Close() error { return b.rc.Close() }
