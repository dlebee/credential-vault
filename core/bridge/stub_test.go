package bridge_test

import (
	"context"
	"encoding/json"
	"github.com/dlebee/credential-vault/core/ports/waiting"
	"sync"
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

type stubCore struct {
	order []string // as SetVaultOrder got it
	mu    sync.Mutex
	// installReason and installChoices are the last Install's.
	installReason  string
	installChoices installer.Choices
	vaults         []engine.Vault
	// logDamage is, by vault, why its activity log takes no entries;
	// restarted lists the vaults RestartLog was called for.
	logDamage   map[string]string
	restarted   []string
	setup       bool
	created     engine.Created
	unlocks     int
	events      chan engine.Event
	approveErr  error
	unlockHold  <-chan struct{}
	recoverHold <-chan struct{}
	planHold    bool
	// planPrompt makes Plan "ask the person" (waiting.Notify) and wait
	// for the channel to close, as a plugin call that prompts does.
	planPrompt <-chan struct{}
	// installed is what Installed lists; newest and newestErr are what
	// NewestVersion answers, newestReads how often it was asked.
	installed   []installer.Record
	newest      string
	newestErr   error
	newestReads int
	// updateHold makes Update send on updateStarted and wait for it to close.
	updateHold    chan struct{}
	updateStarted chan struct{}
	inUnlock      int
	maxUnlock     int
	// reasons are the approval texts the bridge passed, oldest first.
	reasons []string
	// update and updateErr are what Update answers; applied are the plans
	// Install was given.
	update    installer.Update
	updateErr error
	applied   []installer.InstallPlan
	// batchErr is what UpdateAll answers, batchFail its error by plugin.
	batchErr  error
	batchFail map[string]error
	// updates, when set, is what Update answers by plugin.
	updates map[string]installer.Update
	// plan, when its ID is set, is what Plan answers.
	plan installer.InstallPlan
}

func (s *stubCore) said(reason string) {
	s.mu.Lock()
	s.reasons = append(s.reasons, reason)
	s.mu.Unlock()
}

func (s *stubCore) lastReason() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reasons) == 0 {
		return ""
	}
	return s.reasons[len(s.reasons)-1]
}

func newStub() *stubCore {
	return &stubCore{events: make(chan engine.Event, 8)}
}

func (s *stubCore) SetupDone() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setup || len(s.vaults) > 0, nil
}

func (s *stubCore) Setup(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setup = true
	return nil
}

func (s *stubCore) ListVaults() ([]engine.Vault, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]engine.Vault(nil), s.vaults...), nil
}

func (s *stubCore) SetVaultOrder(_ context.Context, names []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.order = names
	return nil
}

func (s *stubCore) ToolUses() []engine.ToolUse {
	return []engine.ToolUse{{Plugin: "azure-cli", Tool: "az", Vault: "prod", Over: []string{"dev"}}}
}

func (s *stubCore) CreateVault(_ context.Context, name string, opt vaults.Options) (engine.Created, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vaults = append(s.vaults, engine.Vault{Name: name, MemoryMB: opt.MemoryMB, CPUs: opt.CPUs, UnlockFor: opt.UnlockFor, State: "locked"})
	s.created = engine.Created{Name: name, Shown: true}
	return s.created, nil
}

func (s *stubCore) Unlock(_ context.Context, _, reason string, _ time.Duration) error {
	s.said(reason)
	s.mu.Lock()
	s.unlocks++
	s.inUnlock++
	if s.inUnlock > s.maxUnlock {
		s.maxUnlock = s.inUnlock
	}
	hold := s.unlockHold
	s.mu.Unlock()
	if hold != nil {
		<-hold
	}
	s.mu.Lock()
	s.inUnlock--
	s.mu.Unlock()
	return nil
}

func (s *stubCore) KeepOpen(context.Context, string, time.Duration) error { return nil }
func (s *stubCore) Lock(string) error                                     { return nil }
func (s *stubCore) Destroy(_ context.Context, _, reason string) error {
	s.said(reason)
	return nil
}
func (s *stubCore) DestroyAll(_ context.Context, reason string) error {
	s.said(reason)
	return nil
}
func (s *stubCore) Recover(ctx context.Context, _ string) (int, error) {
	s.mu.Lock()
	hold := s.recoverHold
	s.mu.Unlock()
	if hold != nil {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-hold:
		}
	}
	return 1, nil
}
func (s *stubCore) NewRecoveryCode(_ context.Context, reason string) error {
	s.said(reason)
	return nil
}
func (s *stubCore) UnlockSettings(context.Context) (engine.UnlockSettings, error) {
	return engine.UnlockSettings{RuleFormat: true, K: 1, Slots: [][]string{{"touchid"}}}, nil
}
func (s *stubCore) AdoptUnlockRule(context.Context) error                    { return nil }
func (s *stubCore) AddUnlockMethod(context.Context, string, string) error    { return nil }
func (s *stubCore) RemoveUnlockMethod(context.Context, string) error         { return nil }
func (s *stubCore) SetPreferredKey(context.Context, string) error            { return nil }
func (s *stubCore) RenameUnlockMethod(context.Context, string, string) error { return nil }
func (s *stubCore) ContinueUnlockFlow()                                      {}
func (s *stubCore) SetupCommit(context.Context) error                        { return nil }
func (s *stubCore) SetupAbort()                                              {}
func (s *stubCore) CancelUnlockFlow()                                        {}
func (s *stubCore) AddSecurityKey(context.Context, string) error             { return nil }
func (s *stubCore) Configure(context.Context, string, vaults.ConfigureOpts) error {
	return nil
}
func (s *stubCore) SetUnlockLimits(time.Duration, time.Duration) error { return nil }
func (s *stubCore) NewestVersion(context.Context, string, string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.newestReads++
	return s.newest, s.newestErr
}
func (s *stubCore) Update(_ context.Context, _, id string) (installer.Update, error) {
	if s.updateHold != nil {
		s.updateStarted <- struct{}{}
		<-s.updateHold
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.updates != nil {
		return s.updates[id], nil
	}
	return s.update, s.updateErr
}
func (s *stubCore) UpdateAll(_ context.Context, plans []installer.InstallPlan) ([]error, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.batchErr != nil {
		return nil, s.batchErr
	}
	s.applied = append(s.applied, plans...)
	failed := make([]error, len(plans))
	for i, p := range plans {
		failed[i] = s.batchFail[p.ID]
	}
	return failed, nil
}
func (s *stubCore) Approve(context.Context, string, string) error {
	return s.approveErr
}
func (s *stubCore) SetShells(context.Context, string, bool) error { return nil }
func (s *stubCore) OpenShell(context.Context, string, int, int, engine.ShellSink) (*engine.Shell, error) {
	return nil, engine.ErrShellsOff
}
func (s *stubCore) Installed(string) ([]installer.Record, error) { return s.installed, nil }
func (s *stubCore) Plan(ctx context.Context, _ installer.Source, vault string, _ map[string][]string) (installer.InstallPlan, error) {
	s.mu.Lock()
	hold := s.planHold
	prompt := s.planPrompt
	s.mu.Unlock()
	if prompt != nil {
		waiting.Notify()
		select {
		case <-prompt:
		case <-ctx.Done():
			return installer.InstallPlan{}, ctx.Err()
		}
		return installer.InstallPlan{ID: "azure-cli", Name: "Azure CLI", Vault: vault}, nil
	}
	if hold {
		<-ctx.Done()
		return installer.InstallPlan{}, ctx.Err()
	}
	s.mu.Lock()
	plan := s.plan
	s.mu.Unlock()
	if plan.ID != "" {
		plan.Vault = vault
		return plan, nil
	}
	return installer.InstallPlan{ID: "azure-cli", Name: "Azure CLI", Vault: vault, Repository: bridge.OfficialRepository,
		Optional: []installer.OptionalTool{{Name: "kubelogin"}}}, nil
}
func (s *stubCore) Install(_ context.Context, plan installer.InstallPlan, c installer.Choices, reason string) error {
	s.mu.Lock()
	s.installReason, s.installChoices = reason, c
	s.applied = append(s.applied, plan)
	s.mu.Unlock()
	return nil
}
func (s *stubCore) Remove(_ context.Context, _, _, reason string) error {
	s.said(reason)
	return nil
}
func (s *stubCore) PluginView(context.Context, string, string) (json.RawMessage, error) {
	return json.RawMessage(`{"status":{"level":"ready","text":"ok"}}`), nil
}
func (s *stubCore) PluginEvent(context.Context, string, string, protocol.UIParams) (json.RawMessage, error) {
	return json.RawMessage(`{"status":{"level":"ready","text":"clicked"}}`), nil
}
func (s *stubCore) Rules(string) ([]rules.Rule, error) { return []rules.Rule{}, nil }
func (s *stubCore) Block(string, string) error         { return nil }
func (s *stubCore) AddRule(context.Context, string, rules.AddRequest) (rules.Rule, error) {
	return rules.Rule{}, nil
}
func (s *stubCore) RemoveRule(string, string) error { return nil }
func (s *stubCore) Unblock(context.Context, string, string) error {
	return nil
}
func (s *stubCore) Activity(string, time.Time) (egress.Snapshot, error) {
	return egress.Snapshot{Vault: "prod"}, nil
}
func (s *stubCore) Audit(string, audit.Filter) ([]audit.Entry, error) {
	return []audit.Entry{}, nil
}
func (s *stubCore) LogDamage(vault string) string { return s.logDamage[vault] }
func (s *stubCore) RestartLog(_ context.Context, vault string) (string, error) {
	s.restarted = append(s.restarted, vault)
	if s.logDamage[vault] == "" {
		return "", audit.ErrNotDamaged
	}
	delete(s.logDamage, vault)
	return "/set-aside/" + vault, nil
}
func (s *stubCore) Events() <-chan engine.Event { return s.events }

var _ bridge.Core = (*stubCore)(nil)

func (s *stubCore) Processes(_ context.Context, vault string) (engine.ProcessList, error) {
	return engine.ProcessList{Vault: vault, Processes: []engine.Process{}}, nil
}

func (s *stubCore) SetupOptions(context.Context) engine.SetupOptions {
	return engine.SetupOptions{Methods: []engine.SetupMethod{{Kind: "touchid", Built: true, Availability: "available"}}, CanFinish: true}
}
func (s *stubCore) SetupRecovery(context.Context) error       { return nil }
func (s *stubCore) SetupFinish(context.Context, string) error { return nil }

func (s *stubCore) SetPrimaryMethod(context.Context, string) error { return nil }
