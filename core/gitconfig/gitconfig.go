// Package gitconfig writes the git config files the app exports for the
// Git plugin. plugin.wasm never writes git config text: it hands the app
// structured rows (hosts, URL prefixes, the signing key, the channel
// token), the app checks every value with Validate, and Render and
// RenderShared write the text. A value that could make git run a program
// or read another file cannot be expressed.
package gitconfig

import (
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Host is one hosts-table row. Patterns and URLs are written into the export.
type Host struct {
	// Patterns are the host names or *.domain globs for this row.
	Patterns []string
	// URLs are extra remote URL prefixes for this row that a provider
	// listed, such as https://ORG@dev.azure.com/ or
	// https://org.visualstudio.com/. Each must name a host the row's
	// patterns cover; others are not written.
	URLs []URL
}

// URL is one remote URL prefix and the host the vault reaches for it.
type URL struct {
	Prefix string
	Host   string
}

// Limits on what one vault's file may hold.
const (
	MaxHosts        = 256
	MaxPatterns     = 64
	MaxURLs         = 64
	MaxLocalBytes   = 128
	MaxCommentBytes = 200
	MaxKeyBytes     = 16 << 10
)

var (
	hostRE     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	userinfoRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	localRE    = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
	vaultRE    = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	keyBlobRE  = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

// keyTypes are the public key types git can sign with through ssh-keygen.
var keyTypes = map[string]bool{
	"ssh-ed25519":                        true,
	"ssh-rsa":                            true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

// Allowed reports whether u can be written for a row with patterns: an
// https prefix of the form https://[user@]host/ whose host is u.Host and
// is covered by one of the patterns (exact, or one level under *.domain).
func Allowed(u URL, patterns []string) bool {
	host := strings.ToLower(u.Host)
	if !hostRE.MatchString(host) {
		return false
	}
	rest, ok := strings.CutPrefix(u.Prefix, "https://")
	if !ok {
		return false
	}
	rest, ok = strings.CutSuffix(rest, "/")
	if !ok {
		return false
	}
	if user, h, found := strings.Cut(rest, "@"); found {
		if !userinfoRE.MatchString(user) {
			return false
		}
		rest = h
	}
	if rest != host {
		return false
	}
	for _, p := range patterns {
		p = strings.ToLower(p)
		if p == host {
			return true
		}
		if suffix, wild := strings.CutPrefix(p, "*"); wild {
			if sub, ok := strings.CutSuffix(host, suffix); ok && sub != "" && !strings.Contains(sub, ".") {
				return true
			}
		}
	}
	return false
}

// Signing is the key chosen with Use to sign commits.
type Signing struct {
	// Public is the authorized_keys line written as user.signingkey.
	Public string
	// Sign is true when this key is the vault's signing key.
	Sign bool
}

// File is the input for one vault's exported gitconfig.
type File struct {
	// Vault is the vault name, written in the file header.
	Vault string
	// GitAddr is the Mac address of the git channel (127.0.0.1:port).
	GitAddr string
	// Local is the channel token written as X-CV-Token. It is not a host credential.
	Local string
	// Hosts are the rows whose exact patterns become insteadOf rules.
	Hosts []Host
	// Signing is the current signing key, if any.
	Signing Signing
	// Helper is the absolute path of the app helper, or empty.
	Helper string
}

// Validate checks every value in f against a strict character set before
// it is rendered. Nothing in a valid File can end a line, start a comment
// or a new section, or name a program other than the app's own helper.
func Validate(f File) error {
	if !vaultRE.MatchString(f.Vault) {
		return fmt.Errorf("git config: vault name %q is not [a-z0-9-]", f.Vault)
	}
	if err := CheckLoopback(f.GitAddr); err != nil {
		return fmt.Errorf("git config: git channel: %w", err)
	}
	if len(f.Local) > MaxLocalBytes || !localRE.MatchString(f.Local) {
		return fmt.Errorf("git config: channel token is not [A-Za-z0-9_-]")
	}
	if len(f.Hosts) > MaxHosts {
		return fmt.Errorf("git config: %d hosts, over the %d limit", len(f.Hosts), MaxHosts)
	}
	for i, h := range f.Hosts {
		if len(h.Patterns) > MaxPatterns {
			return fmt.Errorf("git config: host %d has %d patterns, over the %d limit", i, len(h.Patterns), MaxPatterns)
		}
		if len(h.URLs) > MaxURLs {
			return fmt.Errorf("git config: host %d has %d URL prefixes, over the %d limit", i, len(h.URLs), MaxURLs)
		}
		for _, p := range h.Patterns {
			if !ValidPattern(p) {
				return fmt.Errorf("git config: host pattern %q is not a host name or *.domain", p)
			}
		}
		for _, u := range h.URLs {
			// A prefix the row does not cover is left out by Render; it
			// still must not carry a line break or control character.
			if hasControl(u.Prefix) || hasControl(u.Host) || len(u.Prefix) > 512 || len(u.Host) > 253 {
				return fmt.Errorf("git config: URL prefix %q is refused", u.Prefix)
			}
		}
	}
	if f.Signing.Public != "" {
		if err := ValidSigningKey(f.Signing.Public); err != nil {
			return fmt.Errorf("git config: %w", err)
		}
	}
	if h := f.Helper; h != "" {
		if !filepath.IsAbs(h) || filepath.Clean(h) != h || hasControl(h) || !utf8.ValidString(h) {
			return fmt.Errorf("git config: helper %q is not a clean absolute path", h)
		}
	}
	return nil
}

// ValidPattern reports whether p is a host name or *.domain (any case).
func ValidPattern(p string) bool {
	if len(p) > 253 {
		return false
	}
	p = strings.ToLower(p)
	if rest, ok := strings.CutPrefix(p, "*."); ok {
		return hostRE.MatchString(rest)
	}
	return hostRE.MatchString(p)
}

// ValidSigningKey checks an authorized_keys line: a known key type, a
// base64 blob, and an optional printable comment.
func ValidSigningKey(pub string) error {
	if len(pub) > MaxKeyBytes || !utf8.ValidString(pub) || hasControl(pub) {
		return fmt.Errorf("signing key is not one printable line")
	}
	typ, rest, ok := strings.Cut(pub, " ")
	if !ok || !keyTypes[typ] {
		return fmt.Errorf("signing key type is not an ssh signing key type")
	}
	blob, comment, _ := strings.Cut(rest, " ")
	if !keyBlobRE.MatchString(blob) {
		return fmt.Errorf("signing key blob is not base64")
	}
	if len(comment) > MaxCommentBytes {
		return fmt.Errorf("signing key comment is over %d bytes", MaxCommentBytes)
	}
	return nil
}

// CheckLoopback checks that addr is 127.0.0.1:port.
func CheckLoopback(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return fmt.Errorf("address %q is not 127.0.0.1:port", addr)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return fmt.Errorf("address %q is not 127.0.0.1:port", addr)
	}
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || r == '\uFEFF' {
			return true
		}
	}
	return false
}

// Render returns the gitconfig text for f. Call Validate first. Wildcard
// patterns are omitted from insteadOf because git matches a literal URL
// prefix, not a glob. When Helper is an absolute path and a signing key is
// in use, the file sets gpg.ssh.program to that bare path and
// commit.gpgsign to true. Without a helper, commit.gpgsign is omitted so a
// plain commit still works.
func Render(f File) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# credential-vault git, vault %s\n", f.Vault)
	fmt.Fprintf(&b, "[http \"http://%s/\"]\n\textraHeader = X-CV-Token: %s\n", f.GitAddr, f.Local)
	for _, h := range f.Hosts {
		for _, p := range h.Patterns {
			if strings.HasPrefix(p, "*.") {
				continue
			}
			p = strings.ToLower(p)
			fmt.Fprintf(&b, "[url \"http://%s/%s/\"]\n\tinsteadOf = https://%s/\n", f.GitAddr, p, p)
		}
		for _, u := range h.URLs {
			if !Allowed(u, h.Patterns) {
				continue
			}
			fmt.Fprintf(&b, "[url \"http://%s/%s/\"]\n\tinsteadOf = %s\n", f.GitAddr, strings.ToLower(u.Host), u.Prefix)
		}
	}
	helper := strings.TrimSpace(f.Helper)
	useHelper := helper != "" && filepath.IsAbs(helper)
	if f.Signing.Sign && f.Signing.Public != "" {
		b.WriteString("[gpg]\n\tformat = ssh\n")
		if useHelper {
			// gpg.ssh.program is section gpg, subsection ssh, key program.
			// [gpg] ssh.program is a different key and git rejects the file.
			fmt.Fprintf(&b, "[gpg \"ssh\"]\n\tprogram = %s\n", Quote(filepath.ToSlash(helper)))
		}
		fmt.Fprintf(&b, "[user]\n\tsigningkey = %s\n", Quote(f.Signing.Public))
		if useHelper {
			b.WriteString("[commit]\n\tgpgsign = true\n")
		}
	}
	return b.String()
}

// SharedHeader is the first line of the shared include file.
const SharedHeader = "# credential-vault git: include every vault\n"

// RenderShared returns the shared file that includes each vault's
// <vault>.gitconfig, sorted by name. Every name must be a vault name.
func RenderShared(vaults []string) (string, error) {
	names := append([]string(nil), vaults...)
	sort.Strings(names)
	var b strings.Builder
	b.WriteString(SharedHeader)
	for _, v := range names {
		if !vaultRE.MatchString(v) {
			return "", fmt.Errorf("git config: vault name %q is not [a-z0-9-]", v)
		}
		fmt.Fprintf(&b, "[include]\n\tpath = %s.gitconfig\n", v)
	}
	return b.String(), nil
}

// Quote writes s as a git-config double-quoted value.
func Quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteByte(s[i])
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}
