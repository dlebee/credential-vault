package main

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const lfsBatchKind = "info/lfs/objects/batch"

// maxLFSBatch is the largest batch answer the proxy reads. git-lfs asks
// for 100 objects at a time, which is well under a megabyte.
const maxLFSBatch = 8 << 20

// maxLFSBatchRequest is the largest batch request the proxy reads when
// pushing is off. git-lfs puts 100 objects in one, about 100 bytes each.
const maxLFSBatchRequest = 1 << 20

// downloadsOnly reads a batch request to a host with pushing off and
// refuses it (a status and a message) unless it asks for downloads. The
// host must not be able to read the request as anything else, so it has
// to be one JSON object, said to be JSON, that names its operation once.
// The body goes on as it was sent.
func downloadsOnly(r *http.Request, host string) (int, string) {
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	charset := params["charset"]
	// The git host gets every Content-Type header, so there must be one.
	if err != nil || len(r.Header.Values("Content-Type")) != 1 || (mt != "application/json" && !strings.HasSuffix(mt, "+json")) || (charset != "" && !strings.EqualFold(charset, "utf-8")) {
		return http.StatusUnsupportedMediaType, "vault: the Git LFS request is not sent as JSON"
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxLFSBatchRequest+1))
	if err != nil {
		return http.StatusBadRequest, "vault: the Git LFS request could not be read in full"
	}
	if len(b) > maxLFSBatchRequest {
		return http.StatusRequestEntityTooLarge, "vault: the Git LFS request is too large to check: ask for fewer files at a time"
	}
	op, ok := batchOperation(b)
	if !ok {
		return http.StatusBadRequest, "vault: the Git LFS request is not one JSON object that names its operation once"
	}
	if op != "download" {
		return http.StatusForbidden, pushOff(host)
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	r.ContentLength = int64(len(b))
	r.TransferEncoding = nil
	return 0, ""
}

// batchOperation is the operation a batch request names, or "" when it
// names none. It is not ok when b is not one JSON object, or when two
// servers could read a different operation from it: the name is there
// twice, or in other letter case.
func batchOperation(b []byte) (op string, ok bool) {
	if !utf8.Valid(b) {
		return "", false
	}
	if _, isObject := decodeJSONObject(b); !isObject {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if _, err := dec.Token(); err != nil { // the opening brace
		return "", false
	}
	seen := false
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return "", false
		}
		var value any
		if err := dec.Decode(&value); err != nil {
			return "", false
		}
		name, _ := key.(string)
		if !strings.EqualFold(name, "operation") {
			continue
		}
		if seen || name != "operation" {
			return "", false
		}
		seen = true
		op, _ = value.(string)
	}
	return op, true
}

// lfsBatch checks one Git LFS batch answer before it goes to the Mac.
// Git hosts put credentials in the answer for the follow-up requests,
// some the very Authorization the proxy sent. The follow-up requests to
// the git host are sent back through the proxy instead, which adds the
// token itself, so no credential for the git host is passed on.
type lfsBatch struct {
	// sent is the credential the proxy added; its host is the git host
	// the request was for.
	*sent
	// channel is where the request came in.
	channel channel
	// push is whether the vault lets this host be pushed to.
	push bool
	// unsafe is set when a link to the git host cannot be pointed at the
	// channel safely.
	unsafe bool
}

// batchNames are the names git-lfs reads from an action. It reads them
// in any letter case, so the proxy does too.
var batchNames = []string{"href", "header", "expires_in", "expires_at"}

// decodeBatch reads a batch answer as git-lfs does: a name of an action
// counts in any letter case, the last of a repeated name is the one
// used, and repeated header objects are joined. The result holds each
// name once, in lower case. rewrite is set when the answer has a link, a
// header or a repeated name: what goes to the Mac is then written from
// the result, so no client can read anything else from it.
func decodeBatch(b []byte) (doc map[string]any, rewrite, ok bool) {
	// Checks that b is one JSON object and not nested too deep.
	if _, ok := decodeJSONObject(b); !ok {
		return nil, false, false
	}
	r := &batchReader{dec: json.NewDecoder(bytes.NewReader(b))}
	r.dec.UseNumber()
	v, err := r.value()
	doc, _ = v.(map[string]any)
	if err != nil || doc == nil {
		return nil, false, false
	}
	return doc, r.rewrite, true
}

type batchReader struct {
	dec     *json.Decoder
	rewrite bool
}

func (r *batchReader) value() (any, error) {
	t, err := r.dec.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('['):
		list := []any{}
		for r.dec.More() {
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err = r.dec.Token()
		return list, err
	case json.Delim('{'):
		object := map[string]any{}
		for r.dec.More() {
			t, err := r.dec.Token()
			if err != nil {
				return nil, err
			}
			name, _ := t.(string)
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			for _, known := range batchNames {
				if strings.EqualFold(name, known) {
					name, r.rewrite = known, true
				}
			}
			old, repeated := object[name]
			if repeated {
				r.rewrite = true
			}
			first, _ := old.(map[string]any)
			second, _ := v.(map[string]any)
			if name == "header" && first != nil && second != nil {
				for k, c := range second {
					first[k] = c
				}
				continue
			}
			object[name] = v
		}
		_, err = r.dec.Token()
		return object, err
	}
	return t, nil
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
	doc, rewrite, isJSON := decodeBatch(b)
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
	changed := f.clean(doc, "")
	if f.unsafe {
		f.refuse(resp, "names an address on "+f.host+" that the vault cannot pass on safely")
		return
	}
	if !changed && !rewrite {
		// No link, no header: the answer goes on byte for byte.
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
// name is what v is called in the answer, such as download. It reports
// whether it changed anything.
func (f *lfsBatch) clean(v any, name string) (changed bool) {
	switch x := v.(type) {
	case map[string]any:
		if href, ok := x["href"].(string); ok && f.link(x, href, name) {
			changed = true
		}
		for k, c := range x {
			if s, ok := c.(string); ok && strings.EqualFold(k, "Authorization") && f.carries(s) {
				delete(x, k)
				changed = true
				continue
			}
			if f.clean(c, k) {
				changed = true
			}
		}
	case []any:
		for _, c := range x {
			if f.clean(c, "") {
				changed = true
			}
		}
	}
	return changed
}

// link rewrites one action whose href is on the git host. Links to other
// hosts (presigned storage links) keep their href and their headers. The
// link to download an object gets a ticket, so git-lfs fetches it without
// the local token and can be sent on to a storage host. A link that is
// not one of the LFS paths the proxy serves gets a ticket for that one
// address and the method of its action; without it the proxy would
// refuse the request, and no caller can ask for such an address itself.
func (f *lfsBatch) link(action map[string]any, href, name string) bool {
	u, err := url.Parse(href)
	if err != nil || !sameGitHost(u, f.host) {
		return false
	}
	// A client may read such a path as another one, and the first part of
	// a channel path names the host whose token is used.
	if unsafePath(u) {
		f.unsafe = true
		return false
	}
	m := gitPathRE.FindStringSubmatch(u.Path)
	method := actionMethod(name, f.push)
	switch {
	case m != nil && name == "download" && isLFSObject(m[1]):
		action["href"] = f.channel.ticketLink(u)
	case m == nil && method != "":
		action["href"] = f.channel.signedLink(u, method, f.channel.now.Add(actionTime(action, f.channel.now)), method == http.MethodGet)
	default:
		action["href"] = f.channel.link(u)
	}
	if h, ok := action["header"].(map[string]any); ok {
		for k := range h {
			if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Proxy-Authorization") || strings.EqualFold(k, "Cookie") {
				delete(h, k)
			}
		}
	}
	return true
}

// actionMethod is the method git-lfs uses for an action of a batch
// answer, or "" when the proxy signs no link for it.
func actionMethod(name string, push bool) string {
	switch {
	case name == "download":
		return http.MethodGet
	case name == "upload" && push:
		return http.MethodPut
	case name == "verify":
		return http.MethodPost
	}
	return ""
}

// actionTime is how long a link signed for action works: as long as the
// git host says the action does (expires_in, else expires_at, as git-lfs
// reads them), and never longer than ticketTime.
func actionTime(action map[string]any, now time.Time) time.Duration {
	d := ticketTime
	if n, ok := action["expires_in"].(json.Number); ok {
		if secs, err := n.Int64(); err == nil && secs != 0 {
			if secs > int64(ticketTime/time.Second) {
				return ticketTime
			}
			return time.Duration(secs) * time.Second
		}
	}
	if s, ok := action["expires_at"].(string); ok {
		if at, err := time.Parse(time.RFC3339, s); err == nil && !at.IsZero() {
			d = at.Sub(now)
		}
	}
	return min(d, ticketTime)
}

func (f *lfsBatch) refuse(resp *http.Response, why string) {
	f.sent.refuse(resp, "the Git LFS answer from "+f.host+" "+why+", so it was not passed on: fetch the files another way or ask the host's administrator")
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
