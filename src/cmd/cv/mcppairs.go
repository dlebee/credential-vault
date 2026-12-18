package main

// MCP pairings. The user pairs a client in the app (Settings → Paired
// apps): a name, then Touch ID. The engine makes a random token, writes it
// to ~/.cv/mcp/<client>.token (0600) for the client's launcher to read, and
// keeps only its SHA-256 in ~/.cv/mcp/pairs.json (0600). The token never
// goes through an MCP tool result, so it never reaches a model's transcript.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/src/core/vault"
)

// mcpPair is one paired client as stored.
type mcpPair struct {
	ID      string `json:"id"`
	Name    string `json:"name"`    // typed by the user; shown in every prompt
	KeyHash string `json:"keyHash"` // hex SHA-256 of the token
	// Vaults limits the vaults it sees (empty: every vault). Not in the
	// app's sheet yet; kept so scoping needs no migration.
	Vaults []string `json:"vaults,omitempty"`
	Unlock bool     `json:"unlock"` // may ask to unlock (always with Touch ID)
	Lock   bool     `json:"lock"`   // may lock
	// TokenFile is where the token was written for the launcher.
	TokenFile string    `json:"tokenFile"`
	PairedAt  time.Time `json:"pairedAt"`
	LastUsed  time.Time `json:"lastUsed,omitzero"`
	// LastClientInfo is what the MCP client called itself (initialize's
	// clientInfo). Shown next to Name; never used in a prompt.
	LastClientInfo string `json:"lastClientInfo,omitempty"`
	// Off: the user switched it off; refused until switched back on.
	Off bool `json:"off,omitempty"`
}

func (p mcpPair) allows(name string) bool {
	return len(p.Vaults) == 0 || slices.Contains(p.Vaults, name)
}

func (p mcpPair) fingerprint() string {
	if len(p.KeyHash) < 8 {
		return ""
	}
	return p.KeyHash[:4] + "…" + p.KeyHash[len(p.KeyHash)-4:]
}

// pairView is a pairing as the app lists it: no hash beyond a fingerprint.
type pairView struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Vaults         []string  `json:"vaults,omitempty"`
	Unlock         bool      `json:"unlock"`
	Lock           bool      `json:"lock"`
	PairedAt       time.Time `json:"pairedAt"`
	LastUsed       time.Time `json:"lastUsed,omitzero"`
	LastClientInfo string    `json:"lastClientInfo,omitempty"`
	Fingerprint    string    `json:"fingerprint"`
	TokenFile      string    `json:"tokenFile"`
	Off            bool      `json:"off,omitempty"`
}

func (p mcpPair) view() pairView {
	return pairView{ID: p.ID, Name: p.Name, Vaults: p.Vaults, Unlock: p.Unlock, Lock: p.Lock, PairedAt: p.PairedAt,
		LastUsed: p.LastUsed, LastClientInfo: p.LastClientInfo, Fingerprint: p.fingerprint(), TokenFile: p.TokenFile, Off: p.Off}
}

// pairingResult is what the app shows once, after pairing.
type pairingResult struct {
	Pair      pairView `json:"pair"`
	Helper    string   `json:"helper"`    // the launcher's path
	TokenFile string   `json:"tokenFile"` // written by the engine, 0600
	Code      string   `json:"code"`      // the token itself, for apps that take a key; shown once
	Command   string   `json:"command"`   // for Claude Code
	Desktop   string   `json:"desktop"`   // claude_desktop_config.json snippet
}

func mcpDir() string      { return filepath.Join(vault.Home(), "mcp") }
func pairsPath() string   { return filepath.Join(mcpDir(), "pairs.json") }
func mcpSockPath() string { return filepath.Join(vault.Home(), "run", "mcp.sock") }
func tokenHash(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}

var pairsMu sync.Mutex

// loadPairs reads the records. Read on every MCP message, so a revoke (or
// an edit by another engine) takes effect at once.
func loadPairs() []mcpPair {
	var ps []mcpPair
	if b, err := os.ReadFile(pairsPath()); err == nil {
		json.Unmarshal(b, &ps)
	}
	return ps
}

func savePairs(ps []mcpPair) error {
	if err := os.MkdirAll(mcpDir(), 0o700); err != nil {
		return err
	}
	os.Chmod(mcpDir(), 0o700)
	if ps == nil {
		ps = []mcpPair{}
	}
	b, _ := json.MarshalIndent(ps, "", "  ")
	tmp := pairsPath() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, pairsPath())
}

// pairFor finds the pairing a token belongs to, comparing hashes in
// constant time.
func pairFor(token string) (mcpPair, bool) {
	if token == "" {
		return mcpPair{}, false
	}
	got := sha256.Sum256([]byte(token))
	pairsMu.Lock()
	ps := loadPairs()
	pairsMu.Unlock()
	found, ok := mcpPair{}, false
	for _, p := range ps {
		want, err := hex.DecodeString(p.KeyHash)
		if err == nil && len(want) == len(got) && subtle.ConstantTimeCompare(got[:], want) == 1 {
			found, ok = p, true
		}
	}
	return found, ok
}

// touchPair notes the last use (at most once a minute) and the client's
// own name for itself.
func touchPair(id, clientInfo string) {
	pairsMu.Lock()
	defer pairsMu.Unlock()
	ps := loadPairs()
	changed := false
	for i := range ps {
		if ps[i].ID != id {
			continue
		}
		if time.Since(ps[i].LastUsed) > time.Minute {
			ps[i].LastUsed, changed = time.Now().UTC().Truncate(time.Second), true
		}
		if clientInfo != "" && clientInfo != ps[i].LastClientInfo {
			ps[i].LastClientInfo, changed = clientInfo, true
		}
	}
	if changed {
		savePairs(ps)
	}
}

func newToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "cvp_" + hex.EncodeToString(b[:]), nil
}

// pairClient is the app's "Add pairing": check the name, then make the code
// and its file. No Touch ID: a pairing can only ask, and every unlock is a
// Touch ID naming it.
func (e *engine) pairClient(ctx context.Context, name string) (pairingResult, error) {
	n, err := cleanClientName(name)
	if err != nil {
		return pairingResult{}, err
	}
	for _, p := range loadPairs() {
		if nameKey(p.Name) == nameKey(n) || slug(p.Name) == slug(n) {
			return pairingResult{}, fmt.Errorf("%q is already paired: revoke it first or pick another name", p.Name)
		}
	}
	tok, err := newToken()
	if err != nil {
		return pairingResult{}, err
	}
	var idb [6]byte
	rand.Read(idb[:])
	p := mcpPair{ID: hex.EncodeToString(idb[:]), Name: n, KeyHash: tokenHash(tok), Unlock: true, Lock: true,
		TokenFile: filepath.Join(mcpDir(), slug(n)+".token"), PairedAt: time.Now().UTC().Truncate(time.Second)}
	pairsMu.Lock()
	ps := loadPairs()
	for _, o := range ps { // again, under the lock: two sheets at once
		if nameKey(o.Name) == nameKey(n) || slug(o.Name) == slug(n) {
			pairsMu.Unlock()
			return pairingResult{}, fmt.Errorf("%q is already paired", o.Name)
		}
	}
	if err := os.MkdirAll(mcpDir(), 0o700); err != nil {
		pairsMu.Unlock()
		return pairingResult{}, err
	}
	os.Chmod(mcpDir(), 0o700)
	tmp := p.TokenFile + ".tmp"
	err = os.WriteFile(tmp, []byte(tok+"\n"), 0o600)
	if err == nil {
		err = os.Rename(tmp, p.TokenFile)
	}
	if err == nil {
		err = savePairs(append(ps, p))
	}
	pairsMu.Unlock()
	recordAs(e.log, "you", "mcp.pair", "", err, map[string]string{"client": n, "pair": p.ID, "fingerprint": p.fingerprint(),
		"may": "read, unlock (Touch ID), lock"})
	if err != nil {
		os.Remove(p.TokenFile)
		return pairingResult{}, err
	}
	return pairingFor(p, tok), nil
}

func pairingFor(p mcpPair, tok string) pairingResult {
	helper := helperPath()
	return pairingResult{Pair: p.view(), Helper: helper, TokenFile: p.TokenFile, Code: tok,
		Command: claudeCodeCommand(helper, tok), Desktop: desktopSnippet(helper, tok)}
}

// showPairing reads a pairing's code back from its file, for Show code.
func showPairing(id string) (pairingResult, error) {
	p, ok := pairByID(id)
	if !ok {
		return pairingResult{}, errors.New("no such pairing")
	}
	b, err := os.ReadFile(p.TokenFile)
	if err != nil || filepath.Dir(p.TokenFile) != mcpDir() {
		return pairingResult{}, errors.New("this pairing's code file is gone: unpair it and add it again")
	}
	tok := strings.TrimSpace(string(b))
	if tokenHash(tok) != p.KeyHash {
		return pairingResult{}, errors.New("this pairing's code file was changed: unpair it and add it again")
	}
	return pairingFor(p, tok), nil
}

// revokePair removes a pairing and its token file. No Touch ID: it only
// takes access away. Open sessions of that client are closed at once.
func (e *engine) revokePair(id string) error {
	pairsMu.Lock()
	ps := loadPairs()
	i := slices.IndexFunc(ps, func(p mcpPair) bool { return p.ID == id })
	if i < 0 {
		pairsMu.Unlock()
		return errors.New("no such pairing")
	}
	p := ps[i]
	err := savePairs(slices.Delete(ps, i, i+1))
	pairsMu.Unlock()
	if err == nil && p.TokenFile != "" && filepath.Dir(p.TokenFile) == mcpDir() {
		os.Remove(p.TokenFile)
	}
	recordAs(e.log, "you", "mcp.revoke", "", err, map[string]string{"client": p.Name, "pair": p.ID})
	if err == nil {
		e.mcp.closeSessions(p.ID)
	}
	return err
}

// helperPath is this binary: in the app, the helper at
// Contents/Helpers/credential-vault.app/Contents/MacOS/credential-vault.
func helperPath() string {
	exe, err := os.Executable()
	if err != nil {
		return "credential-vault"
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return exe
}

func shellArg(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t'\"\\$`!*?[]{}()<>|&;#~") {
		return s
	}
	return strconv.Quote(s)
}

// claudeCodeCommand is the line the app shows for Claude Code, code included.
func claudeCodeCommand(helper, tok string) string {
	return fmt.Sprintf("claude mcp add credential-vault -e CV_MCP_TOKEN=%s -- %s mcp", tok, strconv.Quote(helper))
}

// desktopSnippet is the claude_desktop_config.json entry the app shows.
func desktopSnippet(helper, tok string) string {
	v := map[string]any{"mcpServers": map[string]any{"credential-vault": map[string]any{
		"command": helper, "args": []string{"mcp"}, "env": map[string]string{"CV_MCP_TOKEN": tok}}}}
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

// pairByID is the record as it is now.
func pairByID(id string) (mcpPair, bool) {
	pairsMu.Lock()
	defer pairsMu.Unlock()
	for _, p := range loadPairs() {
		if p.ID == id {
			return p, true
		}
	}
	return mcpPair{}, false
}
