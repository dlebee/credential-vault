//go:build fakes

package wstest_test

import (
	"context"
	"encoding/json"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/bridge"
	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/protocol"
)

type tinyCore struct {
	events chan engine.Event
}

func newTiny() *tinyCore {
	return &tinyCore{events: make(chan engine.Event)}
}

func (s *tinyCore) SetVaultOrder(context.Context, []string) error { return nil }
func (s *tinyCore) ToolUses() []engine.ToolUse                    { return nil }
func (s *tinyCore) ListVaults() ([]engine.Vault, error)           { return []engine.Vault{}, nil }
func (s *tinyCore) SetupDone() (bool, error)                      { return false, nil }
func (s *tinyCore) Setup(context.Context) error                   { return nil }
func (s *tinyCore) CreateVault(context.Context, string, vaults.Options) (engine.Created, error) {
	return engine.Created{}, nil
}
func (s *tinyCore) Unlock(context.Context, string, string, time.Duration) error { return nil }
func (s *tinyCore) KeepOpen(context.Context, string, time.Duration) error       { return nil }
func (s *tinyCore) Lock(string) error                                           { return nil }
func (s *tinyCore) SetShells(context.Context, string, bool) error               { return nil }
func (s *tinyCore) OpenShell(context.Context, string, int, int, engine.ShellSink) (*engine.Shell, error) {
	return nil, engine.ErrShellsOff
}
func (s *tinyCore) Destroy(context.Context, string, string) error { return nil }
func (s *tinyCore) DestroyAll(context.Context, string) error      { return nil }
func (s *tinyCore) Recover(context.Context, string) (int, error)  { return 0, nil }
func (s *tinyCore) NewRecoveryCode(context.Context, string) error { return nil }
func (s *tinyCore) UnlockSettings(context.Context) (engine.UnlockSettings, error) {
	return engine.UnlockSettings{RuleFormat: true, K: 1, Slots: [][]string{{"touchid"}}}, nil
}
func (s *tinyCore) AdoptUnlockRule(context.Context) error                    { return nil }
func (s *tinyCore) AddUnlockMethod(context.Context, string, string) error    { return nil }
func (s *tinyCore) RemoveUnlockMethod(context.Context, string) error         { return nil }
func (s *tinyCore) SetPreferredKey(context.Context, string) error            { return nil }
func (s *tinyCore) RenameUnlockMethod(context.Context, string, string) error { return nil }
func (s *tinyCore) ContinueUnlockFlow()                                      {}
func (s *tinyCore) SetupCommit(context.Context) error                        { return nil }
func (s *tinyCore) SetupAbort()                                              {}
func (s *tinyCore) CancelUnlockFlow()                                        {}
func (s *tinyCore) AddSecurityKey(context.Context, string) error             { return nil }
func (s *tinyCore) Configure(context.Context, string, vaults.ConfigureOpts) error {
	return nil
}
func (s *tinyCore) SetUnlockLimits(time.Duration, time.Duration) error { return nil }
func (*tinyCore) UpdateAll(context.Context, []installer.InstallPlan) ([]error, error) {
	return nil, nil
}
func (*tinyCore) NewestVersion(context.Context, string, string) (string, error) { return "", nil }
func (s *tinyCore) Update(context.Context, string, string) (installer.Update, error) {
	return installer.Update{}, nil
}
func (s *tinyCore) Approve(context.Context, string, string) error { return nil }
func (s *tinyCore) Installed(string) ([]installer.Record, error)  { return nil, nil }
func (s *tinyCore) Plan(context.Context, installer.Source, string, map[string][]string) (installer.InstallPlan, error) {
	return installer.InstallPlan{}, nil
}
func (s *tinyCore) Install(context.Context, installer.InstallPlan, installer.Choices, string) error {
	return nil
}
func (s *tinyCore) Remove(context.Context, string, string, string) error { return nil }
func (s *tinyCore) PluginView(context.Context, string, string) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}
func (s *tinyCore) PluginEvent(context.Context, string, string, protocol.UIParams) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}
func (s *tinyCore) Rules(string) ([]rules.Rule, error)            { return nil, nil }
func (s *tinyCore) Block(string, string) error                    { return nil }
func (s *tinyCore) Unblock(context.Context, string, string) error { return nil }
func (s *tinyCore) AddRule(context.Context, string, rules.AddRequest) (rules.Rule, error) {
	return rules.Rule{}, nil
}
func (s *tinyCore) RemoveRule(string, string) error { return nil }
func (s *tinyCore) Activity(string, time.Time) (egress.Snapshot, error) {
	return egress.Snapshot{}, nil
}
func (s *tinyCore) Audit(string, audit.Filter) ([]audit.Entry, error)  { return nil, nil }
func (s *tinyCore) LogDamage(string) string                            { return "" }
func (s *tinyCore) RestartLog(context.Context, string) (string, error) { return "", nil }
func (s *tinyCore) Events() <-chan engine.Event                        { return s.events }

var _ bridge.Core = (*tinyCore)(nil)

func (s *tinyCore) Processes(_ context.Context, vault string) (engine.ProcessList, error) {
	return engine.ProcessList{Vault: vault, Processes: []engine.Process{}}, nil
}

func (s *tinyCore) SetupOptions(context.Context) engine.SetupOptions {
	return engine.SetupOptions{Methods: []engine.SetupMethod{{Kind: "touchid", Built: true, Availability: "available"}}, CanFinish: true}
}
func (s *tinyCore) SetupRecovery(context.Context) error       { return nil }
func (s *tinyCore) SetupFinish(context.Context, string) error { return nil }

func (s *tinyCore) SetPrimaryMethod(context.Context, string) error { return nil }
