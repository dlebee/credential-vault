package mcp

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
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/ports/biometric"
)

const (
	// DesktopPairName is the pairing the released Claude Desktop extension
	// connects as. Its code lives in DesktopTokenFile.
	DesktopPairName = "Claude Desktop"

	tokenPrefix  = "cvp_"
	pairsFile    = "pairs.json"
	settingsFile = "settings.json"
	lastUsedGap  = time.Minute
)

// Errors returned by Pairings methods, wrapped with context.
var (
	// ErrMCPOff means MCP is turned off. Calls are refused and nothing
	// new can be paired.
	ErrMCPOff = errors.New("mcp: MCP is turned off")
	// ErrNotPaired means the code does not match a pairing.
	ErrNotPaired = errors.New("mcp: not paired")
	// ErrNotApproved means Touch ID did not approve the action.
	ErrNotApproved = errors.New("mcp: not approved")
)

// Pairings stores paired apps under a root directory. Codes are written
// 0600. Lookup hashes the presented code and compares in constant time.
// Pairings is safe for concurrent use. Do not copy it.
type Pairings struct {
	root     string
	approver biometric.Approver
	clock    Clock

	mu sync.Mutex
}

// PairingsConfig is everything OpenPairings needs.
type PairingsConfig struct {
	// Root is the absolute data directory. The app uses ~/.cv.
	Root string
	// Approver is Touch ID for pairing and for turning MCP back on.
	Approver biometric.Approver
	// Clock stamps PairedAt and LastUsed. Nil uses WallClock.
	Clock Clock
}

// Pair is one paired app as the settings screen lists it. It holds no code.
type Pair struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	PairedAt       time.Time `json:"pairedAt"`
	LastUsed       time.Time `json:"lastUsed,omitzero"`
	LastClientInfo string    `json:"lastClientInfo,omitempty"`
	Fingerprint    string    `json:"fingerprint"`
	TokenFile      string    `json:"tokenFile"`
}

// PairResult is what the app shows once after pairing. Code is the secret.
type PairResult struct {
	Pair      Pair   `json:"pair"`
	Code      string `json:"code"`
	TokenFile string `json:"tokenFile"`
}

type pairRecord struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	KeyHash        string    `json:"keyHash"`
	TokenFile      string    `json:"tokenFile"`
	PairedAt       time.Time `json:"pairedAt"`
	LastUsed       time.Time `json:"lastUsed,omitzero"`
	LastClientInfo string    `json:"lastClientInfo,omitempty"`
}

type mcpSettings struct {
	Enabled        bool `json:"enabled"`
	ShowVaultNames bool `json:"showVaultNames"`
}

// OpenPairings opens or creates the pairing store under cfg.Root.
func OpenPairings(cfg PairingsConfig) (*Pairings, error) {
	if cfg.Root == "" || !filepath.IsAbs(cfg.Root) {
		return nil, errors.New("mcp: root must be an absolute path")
	}
	if cfg.Approver == nil {
		return nil, errors.New("mcp: nil approver")
	}
	clock := cfg.Clock
	if clock == nil {
		clock = WallClock
	}
	p := &Pairings{root: cfg.Root, approver: cfg.Approver, clock: clock}
	if err := os.MkdirAll(p.dir(), 0o700); err != nil {
		return nil, fmt.Errorf("mcp: pairing dir: %w", err)
	}
	if err := os.Chmod(p.dir(), 0o700); err != nil {
		return nil, fmt.Errorf("mcp: pairing dir: %w", err)
	}
	if _, err := os.Stat(p.settingsPath()); errors.Is(err, os.ErrNotExist) {
		if err := p.saveSettings(mcpSettings{Enabled: false, ShowVaultNames: true}); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, fmt.Errorf("mcp: settings: %w", err)
	}
	return p, nil
}

func (p *Pairings) dir() string          { return filepath.Join(p.root, "mcp") }
func (p *Pairings) pairsPath() string    { return filepath.Join(p.dir(), pairsFile) }
func (p *Pairings) settingsPath() string { return filepath.Join(p.dir(), settingsFile) }

// DesktopTokenFile is <root>/mcp/claude-desktop.token, the path the
// released Claude Desktop extension reads.
func DesktopTokenFile(root string) string {
	return filepath.Join(root, "mcp", slug(DesktopPairName)+".token")
}

// HelperPointer is <root>/run/helper, where the app writes the helper path.
func HelperPointer(root string) string {
	return filepath.Join(root, "run", "helper")
}

// WriteHelper writes the helper path to <root>/run/helper (0600).
func WriteHelper(root, helperPath string) error {
	if root == "" || helperPath == "" {
		return errors.New("mcp: helper path is empty")
	}
	dir := filepath.Join(root, "run")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mcp: helper dir: %w", err)
	}
	path := HelperPointer(root)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(helperPath+"\n"), 0o600); err != nil {
		return fmt.Errorf("mcp: write helper: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("mcp: write helper: %w", err)
	}
	return nil
}

// Enabled reports whether MCP is on.
func (p *Pairings) Enabled() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.loadSettingsLocked().Enabled
}

// ShowVaultNames reports whether paired apps may see vault names.
func (p *Pairings) ShowVaultNames() bool {
	if p == nil {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.loadSettingsLocked().ShowVaultNames
}

// SetShowVaultNames turns "Let paired apps see vault names" on or off.
func (p *Pairings) SetShowVaultNames(on bool) error {
	if p == nil {
		return errors.New("mcp: nil pairings")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.loadSettingsLocked()
	s.ShowVaultNames = on
	return p.saveSettings(s)
}

// SetEnabled turns MCP on or off. Off needs no Touch ID. Turning it on
// again asks the approver. When off, every MCP call is refused and Pair
// refuses to create a new pairing.
func (p *Pairings) SetEnabled(ctx context.Context, on bool) error {
	if p == nil {
		return errors.New("mcp: nil pairings")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if on {
		p.mu.Lock()
		already := p.loadSettingsLocked().Enabled
		p.mu.Unlock()
		if !already {
			if err := p.approve(ctx, "", enableReason()); err != nil {
				return err
			}
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.loadSettingsLocked()
	s.Enabled = on
	return p.saveSettings(s)
}

// Pair creates a pairing for name. MCP must be on. Touch ID is required.
// The one-time code is returned once and written to a 0600 token file.
func (p *Pairings) Pair(ctx context.Context, name string) (PairResult, error) {
	if p == nil {
		return PairResult{}, errors.New("mcp: nil pairings")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	n, err := cleanAppName(name)
	if err != nil {
		return PairResult{}, err
	}
	if !p.Enabled() {
		return PairResult{}, fmt.Errorf("%w: nothing new can be paired", ErrMCPOff)
	}
	if err := p.approve(ctx, "", pairReason(n)); err != nil {
		return PairResult{}, err
	}

	tok, err := newToken()
	if err != nil {
		return PairResult{}, err
	}
	var idb [6]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return PairResult{}, fmt.Errorf("mcp: pairing id: %w", err)
	}
	now := p.clock.Now().UTC().Truncate(time.Second)
	rec := pairRecord{
		ID:        hex.EncodeToString(idb[:]),
		Name:      n,
		KeyHash:   tokenHash(tok),
		TokenFile: filepath.Join(p.dir(), slug(n)+".token"),
		PairedAt:  now,
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.loadSettingsLocked().Enabled {
		return PairResult{}, fmt.Errorf("%w: nothing new can be paired", ErrMCPOff)
	}
	ps, err := p.loadPairsLocked()
	if err != nil {
		return PairResult{}, err
	}
	for _, o := range ps {
		if nameKey(o.Name) == nameKey(n) || slug(o.Name) == slug(n) {
			return PairResult{}, fmt.Errorf("mcp: %q is already paired", o.Name)
		}
	}
	if err := writeFile0600(rec.TokenFile, []byte(tok+"\n")); err != nil {
		return PairResult{}, fmt.Errorf("mcp: token file: %w", err)
	}
	if err := p.savePairsLocked(append(ps, rec)); err != nil {
		_ = os.Remove(rec.TokenFile)
		return PairResult{}, err
	}
	return PairResult{Pair: rec.view(), Code: tok, TokenFile: rec.TokenFile}, nil
}

// List returns every pairing, without codes or hashes.
func (p *Pairings) List() ([]Pair, error) {
	if p == nil {
		return nil, errors.New("mcp: nil pairings")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	ps, err := p.loadPairsLocked()
	if err != nil {
		return nil, err
	}
	out := make([]Pair, len(ps))
	for i, r := range ps {
		out[i] = r.view()
	}
	return out, nil
}

// Unpair removes a pairing and its token file. No Touch ID: it only
// takes access away. The code stops working at once.
func (p *Pairings) Unpair(id string) error {
	if p == nil {
		return errors.New("mcp: nil pairings")
	}
	if id == "" {
		return errors.New("mcp: pairing id is empty")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	ps, err := p.loadPairsLocked()
	if err != nil {
		return err
	}
	i := -1
	for j, r := range ps {
		if r.ID == id {
			i = j
			break
		}
	}
	if i < 0 {
		return fmt.Errorf("mcp: no pairing %q", id)
	}
	rec := ps[i]
	ps = append(ps[:i], ps[i+1:]...)
	if err := p.savePairsLocked(ps); err != nil {
		return err
	}
	if rec.TokenFile != "" && filepath.Dir(rec.TokenFile) == p.dir() {
		_ = os.Remove(rec.TokenFile)
	}
	return nil
}

// UnpairName removes the pairing with this display name. Matching is
// case-insensitive. No Touch ID.
func (p *Pairings) UnpairName(name string) error {
	if p == nil {
		return errors.New("mcp: nil pairings")
	}
	n, err := cleanAppName(name)
	if err != nil {
		return err
	}
	p.mu.Lock()
	ps, err := p.loadPairsLocked()
	p.mu.Unlock()
	if err != nil {
		return err
	}
	for _, r := range ps {
		if nameKey(r.Name) == nameKey(n) {
			return p.Unpair(r.ID)
		}
	}
	return fmt.Errorf("mcp: no pairing named %q", n)
}

// Find returns the pairing with this display name (case-insensitive),
// without its code.
func (p *Pairings) Find(name string) (Pair, error) {
	r, err := p.findRecord(name)
	if err != nil {
		return Pair{}, err
	}
	return r.view(), nil
}

func (p *Pairings) findRecord(name string) (pairRecord, error) {
	if p == nil {
		return pairRecord{}, errors.New("mcp: nil pairings")
	}
	n, err := cleanAppName(name)
	if err != nil {
		return pairRecord{}, err
	}
	p.mu.Lock()
	ps, err := p.loadPairsLocked()
	p.mu.Unlock()
	if err != nil {
		return pairRecord{}, err
	}
	for _, r := range ps {
		if nameKey(r.Name) == nameKey(n) {
			return r, nil
		}
	}
	return pairRecord{}, fmt.Errorf("mcp: no pairing named %q", n)
}

// Reveal asks Touch ID, then reads a pairing's code back from its token
// file for the app to show again. The file must still be this pairing's:
// inside the pairing folder and matching the stored hash.
func (p *Pairings) Reveal(ctx context.Context, name string) (Pair, string, error) {
	r, err := p.findRecord(name)
	if err != nil {
		return Pair{}, "", err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := p.approve(ctx, "", revealReason(r.Name)); err != nil {
		return Pair{}, "", err
	}
	code, err := p.codeOf(r)
	if err != nil {
		return Pair{}, "", err
	}
	return r.view(), code, nil
}

func (p *Pairings) codeOf(r pairRecord) (string, error) {
	if filepath.Dir(r.TokenFile) != p.dir() {
		return "", fmt.Errorf("mcp: %s's code file is outside the pairing folder: unpair it and pair it again", r.Name)
	}
	info, err := os.Lstat(r.TokenFile)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("mcp: %s's code file is gone: unpair it and pair it again", r.Name)
	}
	b, err := os.ReadFile(r.TokenFile)
	if err != nil {
		return "", fmt.Errorf("mcp: %s's code file: %w", r.Name, err)
	}
	code := strings.TrimSpace(string(b))
	got := sha256.Sum256([]byte(code))
	want, err := hex.DecodeString(r.KeyHash)
	if err != nil || subtle.ConstantTimeCompare(got[:], want) != 1 {
		return "", fmt.Errorf("mcp: %s's code file was changed: unpair it and pair it again", r.Name)
	}
	return code, nil
}

// EnsureDesktop returns the Claude Desktop pairing, making it (with
// Touch ID, like any pairing) when it is missing or its code file is gone
// or changed.
func (p *Pairings) EnsureDesktop(ctx context.Context) (Pair, error) {
	if r, err := p.findRecord(DesktopPairName); err == nil {
		if _, err := p.codeOf(r); err == nil {
			return r.view(), nil
		}
		if err := p.Unpair(r.ID); err != nil {
			return Pair{}, err
		}
	}
	got, err := p.Pair(ctx, DesktopPairName)
	if err != nil {
		return Pair{}, err
	}
	return got.Pair, nil
}

// Lookup finds the pairing a code belongs to. The comparison is constant
// time. An empty or unknown code returns ok false.
func (p *Pairings) Lookup(code string) (Pair, bool) {
	if p == nil {
		return Pair{}, false
	}
	got := sha256.Sum256([]byte(code))
	p.mu.Lock()
	defer p.mu.Unlock()
	ps, err := p.loadPairsLocked()
	if err != nil {
		return Pair{}, false
	}
	var found pairRecord
	ok := false
	dummy := sha256.Sum256([]byte("mcp-dummy-code"))
	matchedDummy := subtle.ConstantTimeCompare(got[:], dummy[:]) == 1
	_ = matchedDummy
	for _, r := range ps {
		want, err := hex.DecodeString(r.KeyHash)
		if err != nil || len(want) != len(got) {
			continue
		}
		if subtle.ConstantTimeCompare(got[:], want) == 1 {
			found, ok = r, true
		}
	}
	if code == "" || !ok {
		return Pair{}, false
	}
	return found.view(), true
}

// Touch notes that a pairing was used. LastUsed is written at most once
// a minute. clientInfo is stored when it is non-empty.
func (p *Pairings) Touch(id, clientInfo string) {
	if p == nil || id == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	ps, err := p.loadPairsLocked()
	if err != nil {
		return
	}
	changed := false
	now := p.clock.Now().UTC().Truncate(time.Second)
	info := cleanReason(strings.TrimSpace(clientInfo))
	for i := range ps {
		if ps[i].ID != id {
			continue
		}
		if ps[i].LastUsed.IsZero() || now.Sub(ps[i].LastUsed) >= lastUsedGap {
			ps[i].LastUsed = now
			changed = true
		}
		if info != "" && info != ps[i].LastClientInfo {
			ps[i].LastClientInfo = info
			changed = true
		}
	}
	if changed {
		_ = p.savePairsLocked(ps)
	}
}

// Names returns the display names of every pairing, for reason checks.
func (p *Pairings) Names() []string {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	ps, _ := p.loadPairsLocked()
	out := make([]string, 0, len(ps))
	for _, r := range ps {
		out = append(out, r.Name)
	}
	return out
}

func (p *Pairings) approve(ctx context.Context, vault, reason string) error {
	if p.approver == nil {
		return errors.New("mcp: nil approver")
	}
	res, err := p.approver.Approve(ctx, biometric.Request{Vault: vault, Reason: reason})
	if err != nil {
		return fmt.Errorf("mcp: approval: %w", err)
	}
	if res != biometric.Approved {
		return fmt.Errorf("%w: %s", ErrNotApproved, res)
	}
	return nil
}

func (r pairRecord) view() Pair {
	fp := ""
	if len(r.KeyHash) >= 8 {
		fp = r.KeyHash[:4] + "…" + r.KeyHash[len(r.KeyHash)-4:]
	}
	return Pair{
		ID: r.ID, Name: r.Name, PairedAt: r.PairedAt, LastUsed: r.LastUsed,
		LastClientInfo: r.LastClientInfo, Fingerprint: fp, TokenFile: r.TokenFile,
	}
}

func (p *Pairings) loadPairsLocked() ([]pairRecord, error) {
	b, err := os.ReadFile(p.pairsPath())
	if errors.Is(err, os.ErrNotExist) {
		return []pairRecord{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("mcp: read pairings: %w", err)
	}
	var ps []pairRecord
	if err := json.Unmarshal(b, &ps); err != nil {
		return nil, fmt.Errorf("mcp: parse pairings: %w", err)
	}
	if ps == nil {
		ps = []pairRecord{}
	}
	return ps, nil
}

func (p *Pairings) savePairsLocked(ps []pairRecord) error {
	if ps == nil {
		ps = []pairRecord{}
	}
	b, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return fmt.Errorf("mcp: encode pairings: %w", err)
	}
	if err := writeFile0600(p.pairsPath(), append(b, '\n')); err != nil {
		return fmt.Errorf("mcp: write pairings: %w", err)
	}
	return nil
}

func (p *Pairings) loadSettingsLocked() mcpSettings {
	s := mcpSettings{Enabled: false, ShowVaultNames: true}
	b, err := os.ReadFile(p.settingsPath())
	if err != nil {
		return s
	}
	var raw struct {
		Enabled        bool  `json:"enabled"`
		ShowVaultNames *bool `json:"showVaultNames"`
	}
	if json.Unmarshal(b, &raw) != nil {
		return s
	}
	s.Enabled = raw.Enabled
	if raw.ShowVaultNames != nil {
		s.ShowVaultNames = *raw.ShowVaultNames
	}
	return s
}

func (p *Pairings) saveSettings(s mcpSettings) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("mcp: encode settings: %w", err)
	}
	if err := writeFile0600(p.settingsPath(), append(b, '\n')); err != nil {
		return fmt.Errorf("mcp: write settings: %w", err)
	}
	return nil
}

func writeFile0600(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Chmod(path, 0o600)
}

func tokenHash(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}

func newToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("mcp: token: %w", err)
	}
	return tokenPrefix + hex.EncodeToString(b[:]), nil
}
