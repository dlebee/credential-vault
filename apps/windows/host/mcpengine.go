//go:build windows

package host

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/vaults"
)

// MCPEngine adapts *engine.Engine to mcp.Engine. core/engine.ListVaults
// does not implement mcp.Engine.
type MCPEngine struct {
	eng      *engine.Engine
	approver biometric.Approver
}

// NewMCPEngine wraps eng for the MCP server.
func NewMCPEngine(eng *engine.Engine, approver biometric.Approver) *MCPEngine {
	return &MCPEngine{eng: eng, approver: approver}
}

// Approver implements mcp.Engine.
func (m *MCPEngine) Approver() biometric.Approver { return m.approver }

// ListVaults implements mcp.Engine.
func (m *MCPEngine) ListVaults(context.Context) ([]mcp.VaultInfo, error) {
	list, err := m.eng.ListVaults()
	if err != nil {
		return nil, err
	}
	out := make([]mcp.VaultInfo, 0, len(list))
	for _, v := range list {
		out = append(out, m.info(v))
	}
	return out, nil
}

// DescribeVault implements mcp.Engine.
func (m *MCPEngine) DescribeVault(_ context.Context, name string) (mcp.VaultInfo, error) {
	list, err := m.eng.ListVaults()
	if err != nil {
		return mcp.VaultInfo{}, err
	}
	for _, v := range list {
		if v.Name == name {
			info := m.info(v)
			rules, err := m.eng.Rules(name)
			if err == nil {
				for _, r := range rules {
					info.Rules = append(info.Rules, mcp.RuleInfo{Host: r.Host, Until: r.ExpiresAt})
				}
			}
			return info, nil
		}
	}
	return mcp.VaultInfo{}, mcp.ErrNoVault
}

// Unlock implements mcp.Engine. app is the paired name from the pairing
// record. The reason text is never parsed for the app name.
func (m *MCPEngine) Unlock(ctx context.Context, vault, app, reason string, window time.Duration) (mcp.UnlockResult, error) {
	window = clampWindow(window)
	already := false
	if list, err := m.eng.ListVaults(); err == nil {
		for _, v := range list {
			if v.Name == vault && (v.State == "open" || v.State == string(vaults.StateOpen)) {
				already = true
			}
		}
	}
	if already {
		// The engine treats unlocking an open vault as done; MCP clients
		// are told it was already open.
		return mcp.UnlockResult{Result: "already-open"}, mcp.ErrAlreadyOpen
	}
	m.eng.ApprovalPending(vault, app, reason)
	err := m.eng.UnlockAfterApproval(ctx, vault, reason, window, func() {
		m.eng.ApprovalDone(vault)
	})
	if err != nil {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "already open"):
			return mcp.UnlockResult{Result: "already-open"}, mcp.ErrAlreadyOpen
		case strings.Contains(msg, "no such vault") || strings.Contains(msg, "not found"):
			return mcp.UnlockResult{}, mcp.ErrNoVault
		case strings.Contains(strings.ToLower(msg), "timed out") || strings.Contains(strings.ToLower(msg), "timeout"):
			return mcp.UnlockResult{}, mcp.ErrTimeout
		case strings.Contains(strings.ToLower(msg), "cancel"):
			return mcp.UnlockResult{}, mcp.ErrDenied
		case strings.Contains(strings.ToLower(msg), "not approved") || strings.Contains(strings.ToLower(msg), "denied"):
			return mcp.UnlockResult{}, mcp.ErrDenied
		default:
			return mcp.UnlockResult{}, err
		}
	}
	list, _ := m.eng.ListVaults()
	until := time.Time{}
	for _, v := range list {
		if v.Name == vault {
			until = v.OpenUntil
		}
	}
	return mcp.UnlockResult{Result: "unlocked", Until: until}, nil
}

// Extend implements mcp.Engine: more time for an open vault, after an
// approval. The banner shows while the prompt is up, as for an unlock.
func (m *MCPEngine) Extend(ctx context.Context, vault, app, reason string, window time.Duration) (mcp.UnlockResult, error) {
	m.eng.ApprovalPending(vault, app, reason)
	err := m.eng.Extend(ctx, vault, reason, window)
	m.eng.ApprovalDone(vault)
	switch {
	case err == nil:
	case errors.Is(err, vaults.ErrLocked):
		return mcp.UnlockResult{}, mcp.ErrLocked
	case errors.Is(err, vaults.ErrNotFound):
		return mcp.UnlockResult{}, mcp.ErrNoVault
	case errors.Is(err, vaults.ErrNotApproved) && strings.Contains(err.Error(), string(biometric.TimedOut)):
		return mcp.UnlockResult{}, mcp.ErrTimeout
	case errors.Is(err, vaults.ErrNotApproved):
		return mcp.UnlockResult{}, mcp.ErrDenied
	default:
		return mcp.UnlockResult{}, err
	}
	res := mcp.UnlockResult{Result: "extended"}
	list, err := m.eng.ListVaults()
	if err != nil {
		return res, err
	}
	for _, v := range list {
		if v.Name == vault {
			res.Until = v.OpenUntil
		}
	}
	return res, nil
}

// AddRule implements mcp.Engine. The rule store writes the prompt from the
// request, so the app's words are always shown as the app's.
func (m *MCPEngine) AddRule(ctx context.Context, vault string, req mcp.RuleRequest) (mcp.RuleResult, error) {
	r, err := m.eng.AddRule(ctx, vault, rules.AddRequest{Host: req.Host, For: req.For, App: req.App, Reason: req.Reason})
	switch {
	case err == nil:
		return mcp.RuleResult{Host: r.Host, Until: r.ExpiresAt}, nil
	case errors.Is(err, rules.ErrBlocked):
		return mcp.RuleResult{}, mcp.ErrRuleBlocked
	case errors.Is(err, rules.ErrNotApproved) && strings.Contains(err.Error(), string(biometric.TimedOut)):
		return mcp.RuleResult{}, mcp.ErrTimeout
	case errors.Is(err, rules.ErrNotApproved):
		return mcp.RuleResult{}, mcp.ErrDenied
	default:
		return mcp.RuleResult{}, err
	}
}

// RemoveRule implements mcp.Engine.
func (m *MCPEngine) RemoveRule(_ context.Context, vault, host, app string) error {
	err := m.eng.RemoveAskedRule(vault, host, app)
	if errors.Is(err, rules.ErrNoRule) || errors.Is(err, rules.ErrBlocked) {
		return mcp.ErrNoRule
	}
	return err
}

// Lock implements mcp.Engine.
func (m *MCPEngine) Lock(_ context.Context, vault string) error {
	if err := m.eng.Lock(vault); err != nil {
		if strings.Contains(err.Error(), "no such") {
			return mcp.ErrNoVault
		}
		return err
	}
	return nil
}

// Activity implements mcp.Engine.
func (m *MCPEngine) Activity(_ context.Context, vault string, limit int) ([]mcp.ActivityEntry, error) {
	entries, err := m.eng.Audit(vault, audit.Filter{})
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 20
	}
	out := make([]mcp.ActivityEntry, 0, limit)
	// Audit returns newest first, which is what the tool promises.
	for _, e := range entries {
		if len(out) >= limit {
			break
		}
		out = append(out, mcp.ActivityEntry{
			Time:   e.Time,
			Event:  e.Kind,
			Actor:  e.Plugin,
			Result: "ok",
			Detail: e.Fields,
		})
	}
	return out, nil
}

func (m *MCPEngine) info(v engine.Vault) mcp.VaultInfo {
	state := "locked"
	if v.State == "open" || v.State == string(vaults.StateOpen) {
		state = "open"
	}
	plugins := []string{}
	if recs, err := m.eng.Installed(v.Name); err == nil {
		for _, r := range recs {
			plugins = append(plugins, r.ID)
		}
	}
	n := 0
	if rules, err := m.eng.Rules(v.Name); err == nil {
		n = len(rules)
	}
	return mcp.VaultInfo{
		Name:          v.Name,
		State:         state,
		OpenUntil:     v.OpenUntil,
		Window:        v.UnlockFor,
		WindowMinutes: int(v.UnlockFor.Minutes()),
		MemoryMB:      v.MemoryMB,
		CPUs:          v.CPUs,
		Plugins:       plugins,
		NetworkRules:  n,
		CanUnlock:     true,
		CanLock:       true,
	}
}

func clampWindow(d time.Duration) time.Duration {
	// A window the vaults do not offer uses the vault's own window.
	if d > 0 && vaults.AllowedUnlock(d) {
		return d
	}
	return 0
}

// UnlockMethods implements mcp.UnlockMethodLister: the methods of the
// unlock rule and the primary one. Ids and kinds only.
func (m *MCPEngine) UnlockMethods(ctx context.Context) (mcp.UnlockMethods, error) {
	st, err := m.eng.UnlockSettings(ctx)
	if err != nil {
		return mcp.UnlockMethods{}, err
	}
	out := mcp.UnlockMethods{Primary: st.Primary, Methods: []mcp.UnlockMethodInfo{}}
	for _, um := range st.Methods {
		if um.InRule {
			out.Methods = append(out.Methods, mcp.UnlockMethodInfo{ID: um.ID, Kind: um.Kind})
		}
	}
	return out, nil
}
