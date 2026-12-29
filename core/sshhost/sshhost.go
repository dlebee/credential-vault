// Package sshhost reads the server names a person gives the SSH plugin. They
// become Host lines of an ssh config, so only plain names pass.
package sshhost

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
)

// A name as it is typed after ssh: a DNS name, an address or an alias of the
// person's own config, which may have capitals and underscores.
var nameRE = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9_]([A-Za-z0-9._-]{0,251}[A-Za-z0-9_])?$`)

// Clean reads what a person typed. It takes user@name too, and ssh in front. A
// DNS name or an address is written small: its capitals mean nothing, but ssh
// tells them apart.
func Clean(s string) (string, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimSpace(strings.TrimPrefix(s, "ssh "))
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if strings.ContainsAny(s, ".:") {
		s = strings.ToLower(s)
	}
	if !Valid(s) {
		return "", errors.New("type the server as you type it after ssh: a name or an address, or *.example.com for all under a domain. No port and no folder")
	}
	return s, nil
}

// Valid reports whether s can be a Host pattern, as Clean writes it.
func Valid(s string) bool {
	if strings.ContainsAny(s, ".:") && s != strings.ToLower(s) {
		return false
	}
	if nameRE.MatchString(s) {
		return !strings.Contains(s, "..")
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is6() && a.Zone() == ""
}

// Covers reports whether pattern also matches the servers of host, another
// pattern. Only a *. pattern covers more than itself. ssh compares names with
// their capitals, the servers behind them do not.
func Covers(pattern, host string) bool {
	pattern, host = strings.ToLower(pattern), strings.ToLower(host)
	suffix, wild := strings.CutPrefix(pattern, "*")
	return wild && pattern != host && strings.HasSuffix(strings.TrimPrefix(host, "*"), suffix)
}
