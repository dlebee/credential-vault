package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// loopbackHostRE is the Host header of a request sent to this machine's
// own address, with any port. A web page that points its own name at the
// channel sends that name instead.
var loopbackHostRE = regexp.MustCompile(`^(?i:127\.0\.0\.1|localhost|\[::1\]|\[::ffff:127\.0\.0\.1\])(?::[0-9]{1,5})?$`)

// hostPortRE is a name or address with an optional port, safe to show.
var hostPortRE = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$`)

// ticketHost is 127.0.0.1 in another spelling. git-lfs repeats every
// header of a request when it follows a redirect, but Authorization, so a
// download that may be sent on to a storage host must not carry the local
// token. The exported config adds the token for http://127.0.0.1:<port>/
// only, so a link with this spelling is fetched without it.
const ticketHost = "[::ffff:127.0.0.1]"

const (
	ticketParam = "cv-ticket="
	// ticketTime is how long a download link works: long enough for the
	// last file of a large batch.
	ticketTime = 24 * time.Hour
)

// channel is the address one request came in on, for the git host it is
// for. Links and redirects to that host are pointed back at it.
type channel struct {
	addr  string // the Host header, a loopback address
	host  string // the git host
	local string // the local token
	now   time.Time
}

// link is the channel's address for u, a URL on the git host.
func (c channel) link(u *url.URL) string {
	return join("http://"+c.addr+"/"+c.host+u.EscapedPath(), u.RawQuery)
}

// ticketLink is link for the download of one LFS object by a caller that
// does not send the local token. The ticket in it stands for the token
// for this one address, and only for a while.
func (c channel) ticketLink(u *url.URL) string {
	addr := ticketHost
	if _, port, err := net.SplitHostPort(c.addr); err == nil {
		addr += ":" + port
	}
	query := strings.TrimRight(u.RawQuery, "&")
	until := strconv.FormatInt(c.now.Add(ticketTime).Unix(), 10)
	ticket := ticketParam + until + "." + ticketMAC(c.local, objectTicket, "/"+c.host+u.Path, query, until)
	if query != "" {
		ticket = query + "&" + ticket
	}
	return join("http://"+addr+"/"+c.host+u.EscapedPath(), ticket)
}

// signedLink is link for an address on the git host that is no git or
// LFS path of its own: one the git host named in a batch answer. Its
// ticket is for that address exactly as written, one method, and until
// end. free makes it a link that is asked without the local token, as
// ticketLink does; any other signed link needs the local token as well.
func (c channel) signedLink(u *url.URL, method string, end time.Time, free bool) string {
	addr := c.addr
	if free {
		addr = ticketHost
		if _, port, err := net.SplitHostPort(c.addr); err == nil {
			addr += ":" + port
		}
	}
	path := "/" + c.host + u.EscapedPath()
	query := strings.TrimRight(u.RawQuery, "&")
	until := strconv.FormatInt(end.Unix(), 10)
	ticket := ticketParam + until + "." + ticketMAC(c.local, linkTicket+method, path, query, until)
	if query != "" {
		ticket = query + "&" + ticket
	}
	return join("http://"+addr+path, ticket)
}

// unsafePath reports whether a client may read the path of u as another
// path than the one written: a . or .. part, in any spelling, an encoded
// slash, or a backslash. Behind the channel's address the first part of
// a path names the git host, so such a link could end at another host of
// the vault.
func unsafePath(u *url.URL) bool {
	raw := strings.ToLower(u.EscapedPath())
	for _, bad := range []string{`\`, "%5c", "%2f", "%2e"} {
		if strings.Contains(raw, bad) {
			return true
		}
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			return true
		}
	}
	return strings.Contains(u.Path, `\`)
}

func join(address, query string) string {
	if query == "" {
		return address
	}
	return address + "?" + query
}

// The kinds of ticket. objectTicket is for the download of one LFS
// object, on a path the proxy serves anyway. linkTicket is for another
// address the git host named in a batch answer, with one method.
const (
	noTicket     = ""
	objectTicket = "lfs download"
	linkTicket   = "lfs link "
)

// signed is the valid ticket a request came with.
type signed struct {
	kind  string
	until time.Time
}

func ticketMAC(local, what, path, query, until string) string {
	m := hmac.New(sha256.New, []byte(local))
	m.Write([]byte(what + "\n" + until + "\n" + path + "\n" + query))
	return hex.EncodeToString(m.Sum(nil))
}

// ticketQuery checks the ticket of a request and returns the query
// without it. A download ticket is for GET, and the path still has to be
// an LFS object. A link ticket is for the method and the path it was
// made for, as they are written.
func ticketQuery(r *http.Request, local string, now time.Time) (query string, t signed) {
	if local == "" {
		return "", signed{}
	}
	i := strings.LastIndex(r.URL.RawQuery, ticketParam)
	if i < 0 {
		return "", signed{}
	}
	query = strings.TrimRight(r.URL.RawQuery[:i], "&")
	until, mac, _ := strings.Cut(r.URL.RawQuery[i+len(ticketParam):], ".")
	switch {
	case r.Method == http.MethodGet && hmac.Equal([]byte(mac), []byte(ticketMAC(local, objectTicket, r.URL.Path, query, until))):
		t.kind = objectTicket
	case hmac.Equal([]byte(mac), []byte(ticketMAC(local, linkTicket+r.Method, r.URL.EscapedPath(), query, until))):
		t.kind = linkTicket
	default:
		return "", signed{}
	}
	end, err := strconv.ParseInt(until, 10, 64)
	if err != nil || now.Unix() >= end {
		return "", signed{}
	}
	t.until = time.Unix(end, 0)
	return query, t
}

// sameGitHost reports whether u is on host: that name on the scheme's own
// port.
func sameGitHost(u *url.URL, host string) bool {
	if !strings.EqualFold(u.Hostname(), host) {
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

// redirect handles an answer that sends the caller to another address,
// and reports whether it did. git and git-lfs repeat the local token
// wherever a redirect leads, so one on the git host comes back through
// the channel, and one to another host is refused. Only a download that
// came with a ticket, and so without the local token, is sent on to
// another host: some git hosts keep LFS objects on a storage host.
// Another name of the same row on Git's Hosts tab (Azure DevOps has two)
// counts as the git host: the vault uses the same token for it.
func (c channel) redirect(resp *http.Response, method string, d decision, hosts []Host, ticket bool, t signed) bool {
	to := resp.Header.Get("Location")
	if resp.StatusCode < 300 || resp.StatusCode > 399 {
		// Nobody follows it, and it names the git host's own address.
		resp.Header.Del("Location")
		return false
	}
	if to == "" {
		return false
	}
	from := &url.URL{Scheme: "https", Host: c.host, Path: d.Sub}
	u, err := from.Parse(to)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		replaceAnswer(resp, http.StatusForbidden, "vault: "+c.host+" sent this request on to an address the vault cannot read: check the remote's address")
		return true
	}
	first, same := c.host, sameGitHost(u, c.host)
	if name := strings.ToLower(u.Hostname()); !same && sameGitHost(u, name) && sameRow(d.Entry, name, hosts) {
		// The new address is asked under the new name.
		c.host, same = name, true
	}
	if same {
		next := decide(method, "/"+c.host+u.Path, u.Query().Get("service"), hosts)
		switch {
		case next.Push && next.Code != 0:
			replaceAnswer(resp, next.Code, next.Reason)
		case t.kind == linkTicket && !gitPathRE.MatchString(u.Path) && decideLink(method, "/"+c.host+u.EscapedPath(), hosts).Code == 0:
			// An address the git host named is sent on to another one of
			// the same kind: the same method, until the same time.
			sendOn(resp, c.signedLink(u, method, t.until, ticket))
		case next.Code != 0, ticket && !isLFSObject(next.Kind):
			replaceAnswer(resp, http.StatusForbidden, "vault: "+first+" sent this request on to a page that is not a git address: check the remote's address, and that the account signed in to the vault can open the repository")
		case ticket:
			sendOn(resp, c.ticketLink(u))
		default:
			sendOn(resp, c.link(u))
		}
		return true
	}
	if ticket {
		u.Fragment, u.RawFragment = "", ""
		sendOn(resp, u.String())
		return true
	}
	other := "another host"
	if hostPortRE.MatchString(u.Host) {
		other = strings.ToLower(u.Host)
	}
	replaceAnswer(resp, http.StatusForbidden, "vault: "+c.host+" sent this request on to "+other+", and the vault does not follow it there: change the remote to "+other+", and add that host on Git's Hosts tab if it is not there yet")
	return true
}

// sameRow reports whether name is a git host of the same row on Git's
// Hosts tab as row.
func sameRow(row Host, name string, hosts []Host) bool {
	h, ok := lookupHost(hosts, name)
	return ok && pathHostRE.MatchString(name) && h.ID == row.ID && slices.Equal(h.Patterns, row.Patterns)
}

// sendOn makes resp a redirect to address and nothing else.
func sendOn(resp *http.Response, address string) {
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	resp.Header = http.Header{"Location": {address}}
	setBody(resp, nil)
}
