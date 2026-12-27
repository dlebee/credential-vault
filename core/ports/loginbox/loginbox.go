// Package loginbox is the port for the throwaway login box: a separate,
// short-lived VM with only a browser, opened on a sign-in page so the
// person signs in there instead of in their own browser.
//
// The box is always an option next to the usual routes (the link to the
// person's own browser, the native secure field, the vault's shell). It
// has none of a vault's network rules and nothing of a vault inside. It
// keeps nothing: its disk is read-only under a RAM overlay, and it is
// destroyed when it closes.
//
// The core depends only on this package. apps/macos/loginbox supplies the
// real box.
package loginbox

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Box opens and closes the login box. One box is open at a time: Open
// closes any box already open.
type Box interface {
	// Available reports whether the box's image is installed.
	Available() bool
	// Open starts the box on req.URL. closed is called once when the box
	// closes for any reason: Close, the person closing its window or
	// pressing Cancel in it, the box shutting down, or its time limit.
	Open(req Request, closed func()) error
	// OpenToken starts the box in token mode on req.URL: a token field
	// and "Send to vault" instead of a code. The box seals the pasted
	// token to req.Key; sealed receives that message (the Mac only relays
	// it) and its error goes back to the box. closed is as for Open.
	OpenToken(req TokenRequest, sealed func(msg []byte) error, closed func()) error
	// Close closes the open box, if any.
	Close()
}

// TokenRequest is what a token-mode box opens.
type TokenRequest struct {
	// URL is the page where the token is made: https only.
	URL string
	// Title names the box's window.
	Title string
	// Label names the token in the box ("DigitalOcean" shows "DigitalOcean
	// token"). It is bound into the sealed message, so the vault checks
	// it. Letters, digits, spaces and dashes, 1 to MaxLabelLen.
	Label string
	// Key is the vault's one-use X25519 public key, base64.
	Key string
}

// MaxLabelLen is the longest token label.
const MaxLabelLen = 40

// BoxLabel turns a name into a label the box can carry: letters, digits,
// spaces and dashes, at most MaxLabelLen. It returns "" when nothing is left.
func BoxLabel(name string) string {
	var b strings.Builder
	for _, c := range name {
		if codeChar(c) || c == ' ' {
			b.WriteRune(c)
		}
	}
	s := strings.Join(strings.Fields(b.String()), " ")
	if len(s) > MaxLabelLen {
		s = strings.TrimSpace(s[:MaxLabelLen])
	}
	return s
}

// Validate checks req like Request.Validate, and the label and key.
func (r TokenRequest) Validate() error {
	if err := (Request{URL: r.URL, Title: r.Title}).Validate(); err != nil {
		return err
	}
	if r.Label == "" || BoxLabel(r.Label) != r.Label {
		return fmt.Errorf("loginbox: the label may hold only letters, digits, spaces and dashes")
	}
	if len(r.Key) != 44 {
		return fmt.Errorf("loginbox: the key must be a base64 X25519 public key")
	}
	for _, c := range r.Key {
		if !codeChar(c) && c != '+' && c != '/' && c != '=' {
			return fmt.Errorf("loginbox: the key must be a base64 X25519 public key")
		}
	}
	return nil
}

// ErrUnavailable means the box's image is not installed.
var ErrUnavailable = errors.New("the throwaway browser is not installed")

// Limits on what reaches the box. The URL and code travel on the box's
// kernel command line, so they must hold no spaces or quotes.
const (
	MaxURLLen   = 512
	MaxCodeLen  = 32
	MaxTitleLen = 160
)

// Request is what the box opens.
type Request struct {
	// URL is the sign-in page: https only.
	URL string
	// Code is the device code pinned on top of every page, or empty.
	Code string
	// Title names the box's window, such as "GitHub sign-in".
	Title string
}

// Validate checks req. It accepts only an https URL of plain URL
// characters, a code of letters, digits and dashes, and a printable title.
func (r Request) Validate() error {
	if r.URL == "" || len(r.URL) > MaxURLLen {
		return fmt.Errorf("loginbox: the URL must be 1 to %d characters", MaxURLLen)
	}
	for _, c := range r.URL {
		if !urlChar(c) {
			return fmt.Errorf("loginbox: the URL has a character the box does not take")
		}
	}
	u, err := url.Parse(r.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("loginbox: the URL must be an https address")
	}
	if !plainHost(u.Hostname()) {
		return fmt.Errorf("loginbox: the URL's host has a character the box does not take")
	}
	if len(r.Code) > MaxCodeLen {
		return fmt.Errorf("loginbox: the code is longer than %d characters", MaxCodeLen)
	}
	for _, c := range r.Code {
		if !codeChar(c) {
			return fmt.Errorf("loginbox: the code may hold only letters, digits and dashes")
		}
	}
	if len([]rune(r.Title)) > MaxTitleLen {
		return fmt.Errorf("loginbox: the title is longer than %d characters", MaxTitleLen)
	}
	for _, c := range r.Title {
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("loginbox: the title has a control character")
		}
	}
	return nil
}

// maxShownHost is the longest host a window's title shows whole.
const maxShownHost = 60

// WindowTitle is the title of a box's window. The page fills the box, so
// the title says which host the box was opened at, before the words of
// title: a long title is cut at its end. The host comes from rawURL, which
// the app checked, not from the page. It is where the box started, not
// where the person went from there.
func WindowTitle(rawURL, title string) string {
	if title == "" {
		title = "Sign in"
	}
	title += " (throwaway browser)"
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || !plainHost(u.Hostname()) {
		return title
	}
	host := strings.ToLower(u.Hostname())
	if len(host) > maxShownHost {
		// The end of a host says whose it is.
		host = "…" + host[len(host)-maxShownHost:]
	}
	return "Opened at " + host + ": " + title
}

// plainHost reports whether host has only the characters of a host name.
func plainHost(host string) bool {
	for _, c := range host {
		if !codeChar(c) && c != '.' && c != '_' {
			return false
		}
	}
	return host != ""
}

func urlChar(c rune) bool {
	return c < 0x80 && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		strings.ContainsRune(":/._~%?&=+#-", c))
}

func codeChar(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
}
