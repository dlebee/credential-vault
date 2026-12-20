package resolver

import (
	"io"
	"net/http"
	"net/url"
	"sync"
)

// sizeSpy counts the body of each successful download made while resolving,
// including the body after a redirect. toolsrc checks a checksum by
// downloading the file and then discards those bytes, so the lock records
// the length here and Fetch checks it again.
type sizeSpy struct {
	base http.RoundTripper
	mu   sync.Mutex
	size map[string]int64
	next map[string]string
}

func spyClient(c *http.Client) (*http.Client, *sizeSpy) {
	spy := &sizeSpy{
		size: map[string]int64{},
		next: map[string]string{},
	}
	if c == nil {
		spy.base = http.DefaultTransport
		return &http.Client{Transport: spy}, spy
	}
	clone := *c
	if clone.Transport != nil {
		spy.base = clone.Transport
	} else {
		spy.base = http.DefaultTransport
	}
	clone.Transport = spy
	return &clone, spy
}

func (s *sizeSpy) RoundTrip(req *http.Request) (*http.Response, error) {
	base := s.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if err != nil || resp == nil || req == nil || req.URL == nil {
		return resp, err
	}
	key := req.URL.String()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc, locErr := resp.Location(); locErr == nil {
			s.mu.Lock()
			s.next[key] = loc.String()
			s.mu.Unlock()
		}
		return resp, nil
	}
	if resp.StatusCode != http.StatusOK || resp.Body == nil {
		return resp, nil
	}
	resp.Body = &countBody{ReadCloser: resp.Body, spy: s, key: key}
	return resp, nil
}

func (s *sizeSpy) add(key string, n int64) {
	s.mu.Lock()
	s.size[key] += n
	s.mu.Unlock()
}

// fileSize returns the body length of raw, following redirects recorded
// during the resolve. The second result is false when raw was not downloaded.
func (s *sizeSpy) fileSize(raw string) (int64, bool) {
	if s == nil || raw == "" {
		return 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	starts := []string{raw}
	if u, err := url.Parse(raw); err == nil {
		if canon := u.String(); canon != raw {
			starts = append(starts, canon)
		}
	}
	for _, start := range starts {
		if n, ok := s.follow(start); ok {
			return n, true
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return 0, false
	}
	var match int64
	found := 0
	for key, n := range s.size {
		ku, err := url.Parse(key)
		if err != nil || ku.Path != u.Path || ku.RawQuery != u.RawQuery {
			continue
		}
		match = n
		found++
	}
	if found == 1 {
		return match, true
	}
	return 0, false
}

func (s *sizeSpy) follow(start string) (int64, bool) {
	seen := map[string]bool{}
	u := start
	for hop := 0; hop < 12; hop++ {
		if seen[u] {
			return 0, false
		}
		seen[u] = true
		if n, ok := s.size[u]; ok {
			return n, true
		}
		nxt, ok := s.next[u]
		if !ok {
			return 0, false
		}
		u = nxt
	}
	return 0, false
}

type countBody struct {
	io.ReadCloser
	spy *sizeSpy
	key string
}

func (b *countBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.spy.add(b.key, int64(n))
	}
	return n, err
}
