package main

import (
	"bytes"
	"io"
	"net/http"
	"slices"
	"strings"
)

// The vault's tokens never go back to the computer: an answer that holds one
// is not passed on. The body is searched as it passes, so watches stream.
// An upgraded connection (exec, ssh, files) is not read.

const errEcho = refusal("the cluster's answer holds the vault's sign-in, so it was not passed on")

// refusal is why an answer was not passed on, in words for the person.
type refusal string

func (r refusal) Error() string { return string(r) }

// secrets are the tokens to look for.
type secrets [][]byte

func newSecrets(tokens ...string) secrets {
	var out secrets
	for _, t := range tokens {
		if t != "" {
			out = append(out, []byte(t))
		}
	}
	return out
}

func (s secrets) in(b []byte) bool {
	return slices.ContainsFunc(s, func(tok []byte) bool { return bytes.Contains(b, tok) })
}

func (s secrets) inHeader(h http.Header) bool {
	for name, values := range h {
		if s.in([]byte(name)) || slices.ContainsFunc(values, func(v string) bool { return s.in([]byte(v)) }) {
			return true
		}
	}
	return false
}

// tokenByte reports whether a token can have c in it (RFC 6750's b64token).
func tokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~+/=", c) >= 0
}

func tokenText(s string) bool {
	for i := range len(s) {
		if !tokenByte(s[i]) {
			return false
		}
	}
	return s != ""
}

// waits is how many bytes at the end of b must wait for the next ones: what
// could be the start of any token, going by the kind of characters alone.
// The caller can see how much waits, so it must not depend on the vault's own
// tokens.
func (s secrets) waits(b []byte) int {
	longest := 0
	for _, tok := range s {
		longest = max(longest, len(tok))
	}
	n := 0
	for n < min(longest-1, len(b)) && tokenByte(b[len(b)-1-n]) {
		n++
	}
	return n
}

// scan passes a body on as it arrives and searches it. The end of a read
// waits while it could be the start of a token (waits); a line of a watch
// ends with a newline, so it goes on at once. On a match it fails, which ends
// the answer broken, not complete.
type scan struct {
	src     io.ReadCloser
	secrets func() secrets // asked at each read: a watch outlives a token
	resp    *http.Response
	in      []byte // one read from src
	buf     []byte // searched and not yet passed on
	held    int    // bytes at the end of buf that wait
	err     error
}

func (s *scan) Read(p []byte) (int, error) {
	for {
		if n := copy(p, s.buf[:len(s.buf)-s.held]); n > 0 {
			s.buf = s.buf[n:]
			return n, nil
		}
		if s.err != nil || len(p) == 0 {
			return 0, s.err
		}
		if s.in == nil {
			s.in = make([]byte, 32<<10)
		}
		n, err := s.src.Read(s.in)
		s.buf = append(s.buf, s.in[:n]...)
		found := s.secrets()
		if found.in(s.buf) {
			s.buf, s.held, s.err = nil, 0, errEcho
			_ = s.src.Close()
			return 0, errEcho
		}
		s.held = found.waits(s.buf)
		if err != nil {
			if err != io.EOF { // broken off: what waits is not passed on
				s.buf = s.buf[:len(s.buf)-s.held]
			}
			s.held, s.err = 0, err
			s.resp.Trailer.Del(answerHeader)
			for name, values := range s.resp.Trailer {
				if found.inHeader(http.Header{name: values}) {
					delete(s.resp.Trailer, name)
				}
			}
		}
	}
}

func (s *scan) Close() error { return s.src.Close() }

// earlyWriter drops an early answer (a 1xx before the real one) whose headers
// hold a token.
type earlyWriter struct {
	http.ResponseWriter
	secrets secrets
}

func (w earlyWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w earlyWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		w.Header().Del(answerHeader)
		if w.secrets.inHeader(w.Header()) {
			return
		}
	}
	w.ResponseWriter.WriteHeader(code)
}
