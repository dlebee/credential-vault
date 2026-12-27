package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"regexp"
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
	ticket := ticketParam + until + "." + ticketMAC(c.local, "/"+c.host+u.Path, query, until)
	if query != "" {
		ticket = query + "&" + ticket
	}
	return join("http://"+addr+"/"+c.host+u.EscapedPath(), ticket)
}

func join(address, query string) string {
	if query == "" {
		return address
	}
	return address + "?" + query
}

func ticketMAC(local, path, query, until string) string {
	m := hmac.New(sha256.New, []byte(local))
	m.Write([]byte("lfs download\n" + until + "\n" + path + "\n" + query))
	return hex.EncodeToString(m.Sum(nil))
}

// ticketQuery checks the ticket of a request without the local token and
// returns the query without it. The path still has to be an LFS object.
func ticketQuery(r *http.Request, local string, now time.Time) (query string, ok bool) {
	if local == "" || r.Method != http.MethodGet {
		return "", false
	}
	i := strings.LastIndex(r.URL.RawQuery, ticketParam)
	if i < 0 {
		return "", false
	}
	query = strings.TrimRight(r.URL.RawQuery[:i], "&")
	until, mac, _ := strings.Cut(r.URL.RawQuery[i+len(ticketParam):], ".")
	if !hmac.Equal([]byte(mac), []byte(ticketMAC(local, r.URL.Path, query, until))) {
		return "", false
	}
	end, err := strconv.ParseInt(until, 10, 64)
	return query, err == nil && now.Unix() < end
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
func (c channel) redirect(resp *http.Response, method string, d decision, hosts []Host, ticket bool) bool {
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
	if sameGitHost(u, c.host) {
		next := decide(method, "/"+c.host+u.Path, u.Query().Get("service"), hosts)
		switch {
		case next.Push && next.Code != 0:
			replaceAnswer(resp, next.Code, next.Reason)
		case next.Code != 0, ticket && !isLFSObject(next.Kind):
			replaceAnswer(resp, http.StatusForbidden, "vault: "+c.host+" sent this request on to a page that is not a git address: check the remote's address, and that the account signed in to the vault can open the repository")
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

// sendOn makes resp a redirect to address and nothing else.
func sendOn(resp *http.Response, address string) {
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	resp.Header = http.Header{"Location": {address}}
	setBody(resp, nil)
}
