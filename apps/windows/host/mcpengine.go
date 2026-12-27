//go:build windows

package host

import (
	"context"
	"errors"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/core/mcpadapt"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/vaults"
)

// MCPEngine adapts *engine.Engine to mcp.Engine. core/engine.ListVaults
// does not implement mcp.Engine.
type MCPEngine struct {
	eng      *engine.Engine
	approver biometric.Approver
	// banner is the page's "an app asked" banner, one approval a vault.
	banner *mcpadapt.Banner
}

// NewMCPEngine wraps eng for the MCP server.
func NewMCPEngine(eng *engine.Engine, approver biometric.Approver) *MCPEngine {
	return &MCPEngine{eng: eng, approver: approver, banner: &mcpadapt.Banner{Pending: eng.ApprovalPending, Done: eng.ApprovalDone}}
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
//
// The banner is shown once the approval has been waiting a moment, which
// an unlock the engine turns away at once never does, and it is taken down
// by this request only. The server's wait for an answer ends when the
// prompt does: the vault starting is not part of it.
func (m *MCPEngine) Unlock(ctx context.Context, vault, app, reason string, window time.Duration) (mcp.UnlockResult, error) {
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
	show, end, ok := m.banner.Begin(vault, app, reason)
	if !ok {
		// Another app's approval for this vault is up.
		return mcp.UnlockResult{}, mcp.ErrBusy
	}
	defer end()
	// The banner goes up when the engine has made this request the
	// vault's unlock, not for one it turns away.
	err := m.eng.UnlockForApp(ctx, vault, reason, window, show, func() {
		end()
		mcp.ApprovalAnswered(ctx)
	})
	if err != nil {
		return mcp.UnlockResult{}, mcpadapt.UnlockError(err)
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
	show, end, ok := m.banner.Begin(vault, app, reason)
	if !ok {
		return mcp.UnlockResult{}, mcp.ErrBusy
	}
	show()
	err := m.eng.Extend(ctx, vault, reason, window)
	end()
	if err != nil {
		return mcp.UnlockResult{}, mcpadapt.ExtendError(err)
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
	r, err := m.eng.AddRule(ctx, vault, rules.AddRequest{Host: req.Host, For: req.For, App: req.App, AppID: req.AppID, Reason: req.Reason})
	if err != nil {
		return mcp.RuleResult{}, mcpadapt.RuleError(err)
	}
	// Asked says whether the person approved this request, or the host
	// was already allowed and nothing was asked.
	return mcp.RuleResult{Host: r.Host, Until: r.ExpiresAt, Asked: r.Asked}, nil
}

// RemoveRule implements mcp.Engine: only a rule this pairing asked for.
func (m *MCPEngine) RemoveRule(_ context.Context, vault, host string, by mcp.Caller) error {
	return mcpadapt.RemoveRule(m.eng.RemoveAskedRule, vault, host, by)
}

// Lock implements mcp.Engine.
func (m *MCPEngine) Lock(_ context.Context, vault string) error {
	if err := m.eng.Lock(vault); err != nil {
		if errors.Is(err, vaults.ErrNotFound) {
			return mcp.ErrNoVault
		}
		return err
	}
	return nil
}

// activityTail is how many of the newest audit entries a paired app's
// activity question is answered from: enough for what the tool may return
// after its filter, without reading the whole log.
const activityTail = 2000

// Activity implements mcp.Engine. What a paired app may see of the audit
// log is decided in one place, mcp.FilterActivity, for the pairing that
// asks.
func (m *MCPEngine) Activity(_ context.Context, vault string, limit int, caller mcp.Caller) ([]mcp.ActivityEntry, error) {
	// Audit returns newest first, which is what the tool promises.
	entries, err := m.eng.AuditTail(vault, activityTail)
	if err != nil {
		return nil, err
	}
	return mcp.FilterActivity(entries, limit, caller), nil
}

// Audit implements mcp.Engine. An entry that cannot be written does not
// fail the call it is about.
func (m *MCPEngine) Audit(vault, kind string, fields map[string]string) {
	_ = m.eng.AuditNote(vault, kind, fields)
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
