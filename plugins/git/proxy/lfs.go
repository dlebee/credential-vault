package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const lfsBatchKind = "info/lfs/objects/batch"

// maxLFSBatch is the largest batch answer the proxy reads. git-lfs asks
// for 100 objects at a time, which is well under a megabyte.
const maxLFSBatch = 8 << 20

// channelHostRE is the Host header of a request that came in on the git
// channel: a name or address with an optional port.
var channelHostRE = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$`)

// lfsBatch checks one Git LFS batch answer before it goes to the Mac.
// Git hosts put credentials in the answer for the follow-up requests,
// some the very Authorization the proxy sent. The follow-up requests to
// the git host are sent back through the proxy instead, which adds the
// token itself, so no credential for the git host is passed on.
type lfsBatch struct {
	// host is the git host the request was for.
	host string
	// base is where the request came in, with the host: http://<channel>/<host>.
	base string
	// secrets are the forms of the credential the proxy added.
	secrets []string
}

func newLFSBatch(channel, host, user, token, authorization string) *lfsBatch {
	f := &lfsBatch{host: host, base: "http://" + channel + "/" + host}
	pair := []byte(user + ":" + token)
	for _, s := range []string{
		token,
		authorization,
		base64.RawStdEncoding.EncodeToString(pair),
		base64.RawURLEncoding.EncodeToString(pair),
	} {
		if s != "" {
			f.secrets = append(f.secrets, s)
		}
	}
	return f
}

// carries reports whether s holds the credential the proxy added.
func (f *lfsBatch) carries(s string) bool {
	for _, secret := range f.secrets {
		if strings.Contains(s, secret) {
			return true
		}
	}
	return false
}

// filter replaces resp's body with the checked answer, or with a refusal
// when the answer cannot be checked or still holds the proxy's credential.
func (f *lfsBatch) filter(resp *http.Response) {
	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		f.refuse(resp, "is compressed in a way the vault cannot read")
		return
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxLFSBatch+1))
	_ = resp.Body.Close()
	if err != nil {
		f.refuse(resp, "could not be read in full")
		return
	}
	if len(b) > maxLFSBatch {
		f.refuse(resp, "is too large to check")
		return
	}
	doc, isJSON := decodeJSONObject(b)
	if !isJSON {
		// An error answer may be plain text. A good answer is always JSON.
		switch {
		case ok:
			f.refuse(resp, "is not JSON")
		case f.carries(string(b)):
			f.refuse(resp, "contains the vault's token")
		default:
			setBody(resp, b)
		}
		return
	}
	if !f.clean(doc) {
		// Nothing to take out: the answer goes on byte for byte.
		if f.carriesAny(doc) || f.carries(string(b)) {
			f.refuse(resp, "contains the vault's token")
			return
		}
		setBody(resp, b)
		return
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		f.refuse(resp, "could not be rewritten")
		return
	}
	if f.carriesAny(doc) || f.carries(out.String()) {
		f.refuse(resp, "contains the vault's token")
		return
	}
	setBody(resp, bytes.TrimRight(out.Bytes(), "\n"))
}

// decodeJSONObject parses b as one JSON object and nothing else.
func decodeJSONObject(b []byte) (map[string]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return doc, true
}

// clean walks the whole answer. Every link (an object with an href) to
// the git host is pointed back at the channel without its credentials,
// and an Authorization field that holds the proxy's credential is removed
// wherever it is: links to other hosts, and echoes outside the actions.
// It reports whether it changed anything.
func (f *lfsBatch) clean(v any) (changed bool) {
	switch x := v.(type) {
	case map[string]any:
		if href, ok := x["href"].(string); ok && f.link(x, href) {
			changed = true
		}
		for k, c := range x {
			if s, ok := c.(string); ok && strings.EqualFold(k, "Authorization") && f.carries(s) {
				delete(x, k)
				changed = true
				continue
			}
			if f.clean(c) {
				changed = true
			}
		}
	case []any:
		for _, c := range x {
			if f.clean(c) {
				changed = true
			}
		}
	}
	return changed
}

// link rewrites one action whose href is on the git host. Links to other
// hosts (presigned storage links) keep their href and their headers.
func (f *lfsBatch) link(action map[string]any, href string) bool {
	u, err := url.Parse(href)
	if err != nil || !f.sameHost(u) {
		return false
	}
	local := f.base + u.EscapedPath()
	if u.RawQuery != "" {
		local += "?" + u.RawQuery
	}
	action["href"] = local
	if h, ok := action["header"].(map[string]any); ok {
		for k := range h {
			if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Proxy-Authorization") || strings.EqualFold(k, "Cookie") {
				delete(h, k)
			}
		}
	}
	return true
}

// sameHost reports whether u is on the git host the proxy sends to:
// that name on the scheme's own port.
func (f *lfsBatch) sameHost(u *url.URL) bool {
	if !strings.EqualFold(u.Hostname(), f.host) {
		return false
	}
	switch u.Scheme {
	case "https":
		return u.Port() == "" || u.Port() == "443"
	case "http":
		return u.Port() == "" || u.Port() == "80"
	}
	return false
}

// carriesAny reports whether any name or text value in v holds the
// credential the proxy added.
func (f *lfsBatch) carriesAny(v any) bool {
	switch x := v.(type) {
	case string:
		return f.carries(x)
	case map[string]any:
		for k, c := range x {
			if f.carries(k) || f.carriesAny(c) {
				return true
			}
		}
	case []any:
		for _, c := range x {
			if f.carriesAny(c) {
				return true
			}
		}
	}
	return false
}

func (f *lfsBatch) refuse(resp *http.Response, why string) {
	_ = resp.Body.Close()
	resp.StatusCode, resp.Status = http.StatusBadGateway, "502 Bad Gateway"
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	setBody(resp, []byte("vault: the Git LFS answer from "+f.host+" "+why+", so it was not passed on: fetch the files another way or ask the host's administrator\n"))
}

// setBody makes b the whole body of resp.
func setBody(resp *http.Response, b []byte) {
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	resp.TransferEncoding = nil
	resp.Trailer = nil
	resp.Header.Del("Trailer")
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
}
