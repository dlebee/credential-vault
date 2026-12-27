package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

type store struct {
	mu    sync.Mutex
	dir   string
	hosts []Host
	// tokens are the pasted tokens, by host row id.
	tokens map[string]string
	// tokenHosts are the host patterns each pasted token was set for, by
	// the same id. A token is only ever used for a host one of them covers.
	tokenHosts map[string][]string
	// again are the rows whose stored token could not be tied to one host
	// and was dropped: the person pastes it again.
	again       map[string]bool
	localToken  string
	pendingHost string
}

type diskState struct {
	Hosts      []Host              `json:"hosts"`
	Tokens     map[string]string   `json:"tokens"`
	TokenHosts map[string][]string `json:"tokenHosts,omitempty"`
	PasteAgain []string            `json:"pasteAgain,omitempty"`
	LocalToken string              `json:"localToken"`
}

func openStore(dir string) (*store, error) {
	s := &store{dir: dir, tokens: map[string]string{}, tokenHosts: map[string][]string{}, again: map[string]bool{}}
	path := filepath.Join(dir, "proxy.json")
	b, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read state: %w", err)
		}
		tok, err := randomToken()
		if err != nil {
			return nil, err
		}
		s.localToken = tok
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
		return s, nil
	}
	var st diskState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("parse state: %w", err)
	}
	s.hosts = st.Hosts
	for i := range s.hosts {
		if src, ok := tokenSource(s.hosts[i].Token); ok {
			s.hosts[i].Token = src
		} else {
			s.hosts[i].Token = tokenAuto
		}
	}
	if st.Tokens != nil {
		s.tokens = st.Tokens
	}
	if st.TokenHosts != nil {
		s.tokenHosts = st.TokenHosts
	}
	for _, id := range st.PasteAgain {
		s.again[id] = true
	}
	changed := s.bindOldTokens()
	s.localToken = st.LocalToken
	if s.localToken == "" {
		tok, err := randomToken()
		if err != nil {
			return nil, err
		}
		s.localToken = tok
		changed = true
	}
	if changed {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// bindOldTokens ties each token stored without its hosts (by a version
// that kept only the row id) to the row with that id, when that row
// names one host. A token whose row is gone is deleted. A token whose row
// names several hosts could have been pasted for any of them: it is
// deleted and the row is marked so the person pastes it again. It reports
// whether anything changed.
func (s *store) bindOldTokens() bool {
	changed := false
	for id := range s.tokens {
		if _, ok := s.tokenHosts[id]; ok {
			continue
		}
		changed = true
		var rows []Host
		for _, h := range s.hosts {
			if h.ID == id {
				rows = append(rows, h)
			}
		}
		switch {
		case len(rows) == 1 && oneName(rows[0]):
			s.tokenHosts[id] = lowerPatterns(rows[0].Patterns)
		case len(rows) == 0:
			delete(s.tokens, id)
		default:
			delete(s.tokens, id)
			s.again[id] = true
		}
	}
	for id := range s.tokenHosts {
		if s.tokens[id] == "" {
			delete(s.tokenHosts, id)
			changed = true
		}
	}
	return changed
}

// oneName reports whether a row stands for one git host: one pattern, or
// the patterns of one built-in service (Azure DevOps has two).
func oneName(h Host) bool {
	if len(h.Patterns) == 1 {
		return true
	}
	if len(h.Patterns) == 0 {
		return false
	}
	for _, p := range h.Patterns {
		id, name, _ := presetFor(strings.ToLower(strings.TrimSpace(p)))
		if id != h.ID || name == customName {
			return false
		}
	}
	return true
}

func lowerPatterns(patterns []string) []string {
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func randomToken() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("local token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func (s *store) saveLocked() error {
	st := diskState{Hosts: s.hosts, Tokens: s.tokens, TokenHosts: s.tokenHosts, LocalToken: s.localToken}
	for id := range s.again {
		st.PasteAgain = append(st.PasteAgain, id)
	}
	slices.Sort(st.PasteAgain)
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "proxy.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("write state: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, "proxy.json")); err != nil {
		return fmt.Errorf("rename state: %w", err)
	}
	return nil
}

func (s *store) snapshot() (hosts []Host, local string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	hosts = append([]Host(nil), s.hosts...)
	return hosts, s.localToken
}

func (s *store) setHosts(hosts []Host) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts = hosts
	return s.saveLocked()
}

// removeHost removes a row with everything kept for it: its pasted
// token is deleted from the vault's disk in the same write. It reports
// whether the row existed.
func (s *store) removeHost(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Host, 0, len(s.hosts))
	for _, h := range s.hosts {
		if h.ID != id {
			out = append(out, h)
		}
	}
	if len(out) == len(s.hosts) {
		return false, nil
	}
	s.hosts = out
	delete(s.tokens, id)
	delete(s.tokenHosts, id)
	delete(s.again, id)
	if s.pendingHost == id {
		s.pendingHost = ""
	}
	return true, s.saveLocked()
}

// pasteToken stores a token for the row hostID, bound to the hosts that
// row names now.
func (s *store) pasteToken(hostID, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	token = strings.TrimSpace(token)
	if hostID == "" {
		return fmt.Errorf("no host selected for the pasted token")
	}
	if token == "" {
		return fmt.Errorf("empty token")
	}
	var patterns []string
	for _, h := range s.hosts {
		if h.ID == hostID {
			patterns = lowerPatterns(h.Patterns)
			break
		}
	}
	if len(patterns) == 0 {
		return fmt.Errorf("the host for the pasted token is no longer in this vault")
	}
	s.tokens[hostID] = token
	s.tokenHosts[hostID] = patterns
	delete(s.again, hostID)
	return s.saveLocked()
}

// pastedFor returns the token pasted for row h, for a request to host.
// It is empty unless the token was set for a pattern that covers host
// and that the row still has.
func (s *store) pastedFor(h Host, host string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok := s.tokens[h.ID]
	if tok == "" {
		return ""
	}
	for _, p := range s.boundLocked(h) {
		if matchPattern(p, host) {
			return tok
		}
	}
	return ""
}

// hasPaste reports whether row h has a pasted token for one of its hosts.
func (s *store) hasPaste(h Host) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokens[h.ID] != "" && len(s.boundLocked(h)) > 0
}

// pasteAgain reports whether the token stored for row id was dropped
// because it could not be tied to one host.
func (s *store) pasteAgain(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.again[id]
}

// boundLocked are the patterns of h that its token was set for.
func (s *store) boundLocked(h Host) []string {
	var out []string
	for _, p := range s.tokenHosts[h.ID] {
		if slices.Contains(lowerPatterns(h.Patterns), p) {
			out = append(out, p)
		}
	}
	return out
}

func (s *store) setPending(hostID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pendingHost = hostID
}

func (s *store) takePending() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.pendingHost
	s.pendingHost = ""
	return id
}

func (s *store) local() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.localToken
}
