package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type store struct {
	mu          sync.Mutex
	dir         string
	hosts       []Host
	tokens      map[string]string
	localToken  string
	pendingHost string
}

type diskState struct {
	Hosts      []Host            `json:"hosts"`
	Tokens     map[string]string `json:"tokens"`
	LocalToken string            `json:"localToken"`
}

func openStore(dir string) (*store, error) {
	s := &store{dir: dir, tokens: map[string]string{}}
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
	s.localToken = st.LocalToken
	if s.localToken == "" {
		tok, err := randomToken()
		if err != nil {
			return nil, err
		}
		s.localToken = tok
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func randomToken() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("local token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func (s *store) saveLocked() error {
	st := diskState{Hosts: s.hosts, Tokens: s.tokens, LocalToken: s.localToken}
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
	s.tokens[hostID] = token
	return s.saveLocked()
}

func (s *store) pasted(hostID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokens[hostID]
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
