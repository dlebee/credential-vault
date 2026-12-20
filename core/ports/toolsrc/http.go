package toolsrc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

const maxBody = 128 << 20

func trimBase(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		s = fallback
	}
	return strings.TrimRight(s, "/")
}

func lockedClient(c *http.Client, allow func(host string) bool) *http.Client {
	var out http.Client
	if c != nil {
		out = *c
	}
	out.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("toolsrc: too many redirects")
		}
		if req.URL == nil || !allow(req.URL.Host) {
			host := ""
			if req.URL != nil {
				host = req.URL.Host
			}
			return fmt.Errorf("toolsrc: redirect to %s refused", host)
		}
		return nil
	}
	return &out
}

func allowHost(apiHost string, extra ...string) func(string) bool {
	return func(host string) bool {
		if hostEqual(host, apiHost) {
			return true
		}
		for _, e := range extra {
			if hostEqual(host, e) {
				return true
			}
		}
		return false
	}
}

func hostEqual(a, b string) bool {
	return strings.EqualFold(stripPort(a), stripPort(b))
}

func stripPort(host string) string {
	if host == "" {
		return ""
	}
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		return host
	}
	return h
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Host
}

type fetched struct {
	body   []byte
	header http.Header
}

func get(ctx context.Context, c *http.Client, rawURL string, allow func(string) bool) (fetched, error) {
	if ctx == nil {
		return fetched{}, errors.New("toolsrc: nil context")
	}
	if c == nil {
		c = &http.Client{}
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fetched{}, fmt.Errorf("toolsrc: url %q: %w", rawURL, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fetched{}, fmt.Errorf("toolsrc: url %q: want http or https", rawURL)
	}
	if allow != nil && !allow(u.Host) {
		return fetched{}, fmt.Errorf("toolsrc: download host %s refused", u.Host)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fetched{}, fmt.Errorf("toolsrc: request %s: %w", rawURL, err)
	}
	req.Header.Set("User-Agent", "credential-vault")
	req.Header.Set("Accept", "application/vnd.github+json, application/json")
	resp, err := c.Do(req)
	if err != nil {
		return fetched{}, fmt.Errorf("toolsrc: GET %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fetched{header: resp.Header}, fmt.Errorf("toolsrc: GET %s: %w", rawURL, ErrNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		slurp, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fetched{header: resp.Header}, fmt.Errorf("toolsrc: GET %s: status %d: %s", rawURL, resp.StatusCode, strings.TrimSpace(string(slurp)))
	}
	if resp.ContentLength > maxBody {
		return fetched{}, fmt.Errorf("toolsrc: GET %s: content length %d exceeds %d", rawURL, resp.ContentLength, maxBody)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fetched{}, fmt.Errorf("toolsrc: GET %s: %w", rawURL, err)
	}
	if len(body) > maxBody {
		return fetched{}, fmt.Errorf("toolsrc: GET %s: body exceeds %d bytes", rawURL, maxBody)
	}
	return fetched{body: body, header: resp.Header}, nil
}

func validSegment(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 200 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '-':
		default:
			return false
		}
	}
	return true
}

func checkArch(arch string) error {
	if arch == "" {
		return errors.New("toolsrc: arch is empty")
	}
	if !validSegment(arch) {
		return fmt.Errorf("toolsrc: bad arch %q", arch)
	}
	return nil
}
