package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

// maxAnswerCheck is how much of a text or JSON answer the proxy reads
// before passing any of it on. An answer that fits is checked whole and
// refused cleanly; everything else is checked as it streams.
const maxAnswerCheck = 64 << 10

// minTokenScan is the shortest token searched for as it is. A shorter one
// would be found by chance in honest answers (pack data, object bytes).
// Its Authorization value and its base64 form are always searched for.
const minTokenScan = 8

// errTokenInAnswer ends an answer part of which has already gone out.
var errTokenInAnswer = errors.New("the answer holds the vault's token: stopped")

// sent is the credential the proxy added to one request, in the forms a
// git host could send it back in. Nothing that holds it goes to the Mac.
type sent struct {
	// host is the git host the request was for.
	host string
	// secrets are the forms of the credential.
	secrets []string
}

func newSent(host, user, token, authorization string) *sent {
	c := &sent{host: host}
	pair := []byte(user + ":" + token)
	if len(token) < minTokenScan {
		token = ""
	}
	for _, s := range []string{
		token,
		authorization,
		base64.RawStdEncoding.EncodeToString(pair),
		base64.RawURLEncoding.EncodeToString(pair),
	} {
		if s != "" {
			c.secrets = append(c.secrets, s)
		}
	}
	return c
}

// carriesBytes is carries for bytes.
func (c *sent) carriesBytes(b []byte) bool {
	for _, secret := range c.secrets {
		if bytes.Contains(b, []byte(secret)) {
			return true
		}
	}
	return false
}

// carries reports whether s holds the credential the proxy added.
func (c *sent) carries(s string) bool {
	for _, secret := range c.secrets {
		if strings.Contains(s, secret) {
			return true
		}
	}
	return false
}

// credentialByte reports whether c is a character that tokens and base64
// are made of (RFC 6750, b64token).
func credentialByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~+/=", c) >= 0
}

// usualForm reports whether secret is made of such characters alone, after
// the scheme of an Authorization value.
func usualForm(secret string) bool {
	for _, scheme := range authSchemes {
		if rest, ok := strings.CutPrefix(secret, scheme); ok {
			secret = rest
			break
		}
	}
	return !strings.ContainsFunc(secret, func(r rune) bool { return r > 0x7f || !credentialByte(byte(r)) })
}

// authSchemes are how the Authorization values the proxy adds begin.
var authSchemes = []string{"Basic ", "Bearer "}

// waits is how many bytes at the end of b wait for the next ones: the
// characters there that a credential could be made of, with the scheme in
// front of them, up to one less than the longest form. A pasted token may
// have any other character; then every byte counts.
func (c *sent) waits(b []byte) int {
	longest, usual := 0, true
	for _, secret := range c.secrets {
		longest = max(longest, len(secret))
		usual = usual && usualForm(secret)
	}
	most := min(longest-1, len(b))
	if !usual {
		return max(most, 0)
	}
	n := 0
	for n < most && credentialByte(b[len(b)-1-n]) {
		n++
	}
	for _, scheme := range authSchemes {
		if bytes.HasSuffix(b[:len(b)-n], []byte(scheme)) {
			return min(n+len(scheme), most)
		}
	}
	return n
}

// carriesAny reports whether any name or text value in v, a decoded JSON
// value, holds the credential the proxy added.
func (c *sent) carriesAny(v any) bool {
	switch x := v.(type) {
	case string:
		return c.carries(x)
	case map[string]any:
		for k, child := range x {
			if c.carries(k) || c.carriesAny(child) {
				return true
			}
		}
	case []any:
		for _, child := range x {
			if c.carriesAny(child) {
				return true
			}
		}
	}
	return false
}

// inHeader reports whether a header name or value holds the credential.
func (c *sent) inHeader(h http.Header) bool {
	for k, vs := range h {
		if c.carries(k) {
			return true
		}
		for _, v := range vs {
			if c.carries(v) {
				return true
			}
		}
	}
	return false
}

// refuse replaces resp, headers included, with a 502 that says msg.
func (c *sent) refuse(resp *http.Response, msg string) {
	replaceAnswer(resp, http.StatusBadGateway, "vault: "+msg)
}

// replaceAnswer replaces resp, headers included, with a text answer.
func replaceAnswer(resp *http.Response, code int, msg string) {
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	resp.StatusCode, resp.Status = code, strconv.Itoa(code)+" "+http.StatusText(code)
	resp.Header = http.Header{}
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	setBody(resp, []byte(msg+"\n"))
}

// refuseAnswer refuses an answer that holds the credential.
func (c *sent) refuseAnswer(resp *http.Response) {
	c.refuse(resp, "the answer from "+c.host+" contains the vault's token, so it was not passed on: ask the host's administrator")
}

// checkBody makes sure the body of an answer does not carry the
// credential to the Mac. A text or JSON answer that fits in
// maxAnswerCheck is read whole before any of it is sent, and refused when
// it holds the credential. Every other body, pack data and LFS objects
// included, is searched as it streams (scanBody).
func (c *sent) checkBody(resp *http.Response) {
	if resp.Body == nil || resp.Body == http.NoBody {
		return
	}
	src := resp.Body
	if readableAnswer(resp.Header) {
		head, err := io.ReadAll(io.LimitReader(src, maxAnswerCheck))
		found := c.carriesBytes(head)
		if !found && err == nil && len(head) < maxAnswerCheck {
			// The whole answer: a JSON one is also read as JSON, so a
			// token written with escapes is seen.
			if doc, ok := decodeJSONObject(head); ok {
				found = c.carriesAny(doc)
			}
		}
		if found {
			c.refuseAnswer(resp)
			return
		}
		src = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(head), src), src}
	}
	resp.Body = &scanBody{src: src, c: c, buf: make([]byte, 32<<10)}
}

// readableAnswer reports whether an answer is text or JSON. An answer
// with no content type counts.
func readableAnswer(h http.Header) bool {
	ct := h.Get("Content-Type")
	if strings.TrimSpace(ct) == "" {
		return true
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mt, _, _ = strings.Cut(ct, ";")
	}
	mt = strings.ToLower(strings.TrimSpace(mt))
	return strings.HasPrefix(mt, "text/") || strings.HasPrefix(mt, "message/") ||
		mt == "application/json" || strings.HasSuffix(mt, "+json") ||
		mt == "application/xml" || strings.HasSuffix(mt, "+xml")
}

// scanBody passes a body on as it arrives and searches it for the
// credential. Characters at the end that a credential could be made of
// wait for the next ones (waits), so a credential that comes in pieces is
// found before its first byte is passed on; everything else, such as a
// progress line with its line end, goes on at once. On a match it closes the upstream body and
// fails the read: the Mac gets a cut-off answer, never a complete one,
// and never the credential.
type scanBody struct {
	src io.ReadCloser
	c   *sent
	buf []byte
	// win is what has been read and searched but not passed on; the
	// first out bytes of it may be passed on.
	win []byte
	out int
	err error
}

func (s *scanBody) Read(p []byte) (int, error) {
	for s.out == 0 && s.err == nil {
		n, err := s.src.Read(s.buf)
		s.win = append(s.win, s.buf[:n]...)
		if s.c.carriesBytes(s.win) {
			_ = s.src.Close()
			s.win, s.err = nil, errTokenInAnswer
			break
		}
		if err != nil {
			s.out, s.err = len(s.win), err
			if err != io.EOF { // broken off: what waits is not passed on
				s.out -= s.c.waits(s.win)
			}
			break
		}
		s.out = len(s.win) - s.c.waits(s.win)
	}
	if s.out > 0 {
		n := copy(p, s.win[:s.out])
		s.out -= n
		// Move what is left to the front, so win does not grow.
		s.win = s.win[:copy(s.win, s.win[n:])]
		return n, nil
	}
	return 0, s.err
}

func (s *scanBody) Close() error { return s.src.Close() }

// trailerCheck drops a trailer that holds the credential. Trailers come
// after the body, when the answer can no longer be refused.
type trailerCheck struct {
	io.ReadCloser
	resp *http.Response
	c    *sent
}

func (t *trailerCheck) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if err != nil {
		for k, vs := range t.resp.Trailer {
			if t.c.inHeader(http.Header{k: vs}) {
				delete(t.resp.Trailer, k)
			}
		}
	}
	return n, err
}

// finalOnly passes on only the final answer of a request. The headers of
// an interim (1xx) answer would reach the Mac without being checked.
type finalOnly struct {
	http.ResponseWriter
}

func (w finalOnly) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w finalOnly) Unwrap() http.ResponseWriter { return w.ResponseWriter }
