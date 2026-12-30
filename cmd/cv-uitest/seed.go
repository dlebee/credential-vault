//go:build fakes

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/protocol"
)

func validSeed(name string) bool {
	switch name {
	case "empty", "setup-done", "two-vaults", "all-plugins", "recovery":
		return true
	default:
		return false
	}
}

func (h *harness) applySeed(name string) error {
	if !validSeed(name) {
		return fmt.Errorf("cv-uitest: unknown seed %q", name)
	}
	switch name {
	case "empty":
		return nil
	case "setup-done":
		return h.setup()
	case "two-vaults":
		return h.seedTwoVaults()
	case "all-plugins":
		return h.seedAllPlugins()
	case "recovery":
		return h.seedRecovery()
	default:
		return fmt.Errorf("cv-uitest: unknown seed %q", name)
	}
}

func (h *harness) scriptApprove(n int) error {
	seq := make([]biometric.Result, n)
	for i := range seq {
		seq[i] = biometric.Approved
	}
	return h.Bio.Script(seq...)
}

func (h *harness) setup() error {
	if err := h.scriptApprove(1); err != nil {
		return err
	}
	if err := h.Engine.Setup(context.Background()); err != nil {
		return fmt.Errorf("cv-uitest: setup: %w", err)
	}
	return nil
}

func (h *harness) createVault(name string) error {
	if done, err := h.Engine.SetupDone(); err != nil {
		return err
	} else if !done {
		if err := h.setup(); err != nil {
			return err
		}
	}
	if err := h.scriptApprove(1); err != nil {
		return err
	}
	_, err := h.Engine.CreateVault(context.Background(), name, vaults.Options{UnlockFor: 15 * time.Minute})
	if err != nil {
		return fmt.Errorf("cv-uitest: create %s: %w", name, err)
	}
	return nil
}

func (h *harness) unlockVault(name string) error {
	if err := h.scriptApprove(1); err != nil {
		return err
	}
	if err := h.Engine.Unlock(context.Background(), name, "unlock "+name, 0); err != nil {
		return fmt.Errorf("cv-uitest: unlock %s: %w", name, err)
	}
	return nil
}

func (h *harness) installPlugin(vault, id string, vars map[string][]string) error {
	if h.Plugins == nil {
		return fmt.Errorf("cv-uitest: plugins are not built")
	}
	p, ok := h.Plugins.Plugins[id]
	if !ok {
		return fmt.Errorf("cv-uitest: unknown plugin %s", id)
	}
	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/" + id},
		Folder: &releases.LocalFolder{Dir: p.Dist},
	}
	plan, err := h.Engine.Plan(context.Background(), src, vault, vars)
	if err != nil {
		return fmt.Errorf("cv-uitest: plan %s: %w", id, err)
	}
	if err := h.scriptApprove(1); err != nil {
		return err
	}
	if err := h.Engine.Install(context.Background(), plan, installer.Choices{Variables: vars}, "Add "+plan.Name+" to vault "+vault+"."); err != nil {
		return fmt.Errorf("cv-uitest: install %s: %w", id, err)
	}
	return nil
}

func (h *harness) seedTwoVaults() error {
	if err := h.createVault("prod"); err != nil {
		return err
	}
	if err := h.unlockVault("prod"); err != nil {
		return err
	}
	if err := h.installPlugin("prod", "kubernetes", nil); err != nil {
		return err
	}
	if err := h.installPlugin("prod", "git", nil); err != nil { // Git has no hosts of its own
		return err
	}
	if err := h.installPlugin("prod", "azure-cli", nil); err != nil {
		return err
	}
	if err := h.scriptApprove(1); err != nil {
		return err
	}
	if err := h.createVault("staging"); err != nil {
		return err
	}
	return nil
}

func (h *harness) seedAllPlugins() error {
	if err := h.createVault("prod"); err != nil {
		return err
	}
	if err := h.unlockVault("prod"); err != nil {
		return err
	}
	order := []string{"azure-cli", "github-cli", "digitalocean", "linode", "wrangler", "ssh", "kevaso", "kevaso-admin", "git", "kubernetes"}
	for _, id := range order {
		if err := h.installPlugin("prod", id, nil); err != nil {
			return err
		}
	}
	if err := h.signInAzure(); err != nil {
		return err
	}
	if err := h.signInGitHub(); err != nil {
		return err
	}
	if err := h.signInToken("digitalocean", "do-sign-in", inetfake.DefaultDigitalOceanToken); err != nil {
		return err
	}
	if err := h.signInToken("linode", "linode-signin", inetfake.DefaultLinodeToken); err != nil {
		return err
	}
	if err := h.signInWrangler(); err != nil {
		return err
	}
	if err := h.makeSSHKey(); err != nil {
		return err
	}
	if err := h.signInKevaso(); err != nil {
		return err
	}
	if err := h.signInKevasoAdmin(); err != nil {
		return err
	}
	return h.addLabCluster()
}

func (h *harness) signInAzure() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := h.Engine.PluginEvent(ctx, "prod", "azure-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "azure-sign-in"}); err != nil {
		return fmt.Errorf("cv-uitest: azure sign-in: %w", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		view, err := h.Engine.PluginView(ctx, "prod", "azure-cli")
		if err != nil {
			return err
		}
		if strings.Contains(string(view), "Signed in to Azure") {
			vals, err := protocol.NewStringsValue([]string{"sub-a", "sub-b"})
			if err != nil {
				return err
			}
			_, err = h.Engine.PluginEvent(ctx, "prod", "azure-cli", protocol.UIParams{
				Kind:   protocol.UISubmit,
				ID:     "subscriptions-form",
				Values: map[string]protocol.UIValue{"subscriptions": vals},
			})
			if err != nil {
				return fmt.Errorf("cv-uitest: azure subscriptions: %w", err)
			}
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("cv-uitest: azure did not sign in")
}

func (h *harness) signInGitHub() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := h.Engine.PluginEvent(ctx, "prod", "github-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "github-sign-in"}); err != nil {
		return fmt.Errorf("cv-uitest: github sign-in: %w", err)
	}
	if err := h.Inet.ApproveGitHub(); err != nil {
		return err
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		view, err := h.Engine.PluginEvent(ctx, "prod", "github-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "github-refresh"})
		if err != nil {
			return err
		}
		if strings.Contains(string(view), "Signed in to GitHub") {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("cv-uitest: github did not sign in")
}

func (h *harness) signInWrangler() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := h.Engine.PluginEvent(ctx, "prod", "wrangler", protocol.UIParams{Kind: protocol.UIClick, ID: "wrangler-sign-in"}); err != nil {
		return fmt.Errorf("cv-uitest: wrangler sign-in: %w", err)
	}
	if err := h.Inet.ApproveCloudflare(); err != nil {
		return err
	}
	for ; ctx.Err() == nil; time.Sleep(50 * time.Millisecond) {
		view, err := h.Engine.PluginView(ctx, "prod", "wrangler")
		if err != nil {
			return err
		}
		if strings.Contains(string(view), "Signed in to Cloudflare") {
			return nil
		}
	}
	return errors.New("cv-uitest: wrangler did not sign in")
}

func (h *harness) makeSSHKey() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	name, err := protocol.NewStringValue("work")
	if err != nil {
		return err
	}
	view, err := h.Engine.PluginEvent(ctx, "prod", "ssh", protocol.UIParams{Kind: protocol.UISubmit, ID: "ssh-make",
		Values: map[string]protocol.UIValue{"ssh-make-name": name}})
	if err == nil && !strings.Contains(string(view), "made here") {
		err = errors.New("no key was made")
	}
	if err != nil {
		return fmt.Errorf("cv-uitest: ssh key: %w", err)
	}
	// The new key is selected, which a snapshot does not keep.
	if _, err := h.Engine.PluginEvent(ctx, "prod", "ssh", protocol.UIParams{Kind: protocol.UISelect, ID: "ssh-keys", Rows: []string{}}); err != nil {
		return fmt.Errorf("cv-uitest: ssh key: %w", err)
	}
	return nil
}

func (h *harness) signInKevaso() error {
	h.Prompt.ScriptSecret(promptfake.Answer{Value: []byte(h.Kevaso.Invite("dev", false))})
	return h.submitKevaso("kevaso", "kevaso-sign-in", "Signed in as dev", map[string]string{"kevaso-line": h.Kevaso.Login(kevasoAddr), "kevaso-name": "home"})
}

// signInKevasoAdmin signs in over SSH, with the key of makeSSHKey.
func (h *harness) signInKevasoAdmin() error {
	return h.submitKevaso("kevaso-admin", "kevaso-admin-ssh", "Signed in as credential-vault-", map[string]string{"kevaso-admin-ssh-address": kevasoHost, "kevaso-admin-ssh-key": "work"})
}

// submitKevaso fills in the sign-in of a Kevaso plugin, which asks for one
// approval.
func (h *harness) submitKevaso(plugin, form, done string, values map[string]string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	in := map[string]protocol.UIValue{}
	for k, s := range values {
		v, err := protocol.NewStringValue(s)
		if err != nil {
			return err
		}
		in[k] = v
	}
	if err := h.scriptApprove(1); err != nil {
		return err
	}
	if _, err := h.Engine.PluginEvent(ctx, "prod", plugin, protocol.UIParams{Kind: protocol.UISubmit, ID: form, Values: in}); err != nil {
		return fmt.Errorf("cv-uitest: %s sign-in: %w", plugin, err)
	}
	for ; ctx.Err() == nil; time.Sleep(50 * time.Millisecond) {
		view, err := h.Engine.PluginView(ctx, "prod", plugin)
		if err != nil {
			return err
		}
		if strings.Contains(string(view), done) {
			return nil
		}
	}
	return fmt.Errorf("cv-uitest: %s did not sign in", plugin)
}

func (h *harness) signInToken(plugin, clickID, token string) error {
	h.Prompt.ScriptSecret(promptfake.Answer{Value: []byte(token)})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	view, err := h.Engine.PluginEvent(ctx, "prod", plugin, protocol.UIParams{Kind: protocol.UIClick, ID: clickID})
	if err != nil {
		return fmt.Errorf("cv-uitest: %s sign-in: %w", plugin, err)
	}
	if strings.Contains(string(view), token) {
		return fmt.Errorf("cv-uitest: %s token leaked into the view", plugin)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(string(view), "Signed in") {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
		view, err = h.Engine.PluginView(ctx, "prod", plugin)
		if err != nil {
			return err
		}
		if strings.Contains(string(view), token) {
			return fmt.Errorf("cv-uitest: %s token leaked into the view", plugin)
		}
	}
	return fmt.Errorf("cv-uitest: %s not signed in: %s", plugin, view)
}

func (h *harness) addLabCluster() error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	view, err := h.Engine.PluginEvent(ctx, "prod", "kubernetes", protocol.UIParams{Kind: protocol.UIClick, ID: "add-clusters"})
	if err != nil {
		return fmt.Errorf("cv-uitest: discover clusters: %w", err)
	}
	_ = view
	// The picker lists clusters from the provider plugins; pick aks-prod
	// in its table, then one Touch ID for its address.
	var row string
	var last []byte
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) && row == "" {
		v, err := h.Engine.PluginView(ctx, "prod", "kubernetes")
		if err == nil {
			last = v
			row = pickerRow(v, "aks-prod")
		}
		if row == "" {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if row == "" {
		if len(last) > 1500 {
			last = last[:1500]
		}
		return fmt.Errorf("cv-uitest: aks-prod not in the cluster picker; last view: %s", last)
	}
	if _, err := h.Engine.PluginEvent(ctx, "prod", "kubernetes", protocol.UIParams{Kind: protocol.UISelect, ID: "add-table", Rows: []string{row}}); err != nil {
		return fmt.Errorf("cv-uitest: pick cluster: %w", err)
	}
	if err := h.scriptApprove(1); err != nil {
		return err
	}
	if _, err := h.Engine.PluginEvent(ctx, "prod", "kubernetes", protocol.UIParams{Kind: protocol.UIClick, ID: "add-picked"}); err != nil {
		return fmt.Errorf("cv-uitest: add cluster: %w", err)
	}
	deadline = time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		v, err := h.Engine.PluginView(ctx, "prod", "kubernetes")
		if err == nil && strings.Contains(string(v), "aks-prod") && !strings.Contains(string(v), "Adding 1 cluster") && !strings.Contains(string(v), "add-table") {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("cv-uitest: cluster was not added")
}

func (h *harness) seedRecovery() error {
	if err := h.createVault("prod"); err != nil {
		return err
	}
	if err := h.scriptApprove(1); err != nil {
		return err
	}
	if err := h.createVault("staging"); err != nil {
		return err
	}
	h.Sealer.SimulateEnrollmentChange()
	return nil
}

// pickerRow returns the add-table row id of the named cluster, or "".
func pickerRow(view []byte, name string) string {
	var walk func(any) string
	walk = func(n any) string {
		switch v := n.(type) {
		case map[string]any:
			if t, ok := v["table"].(map[string]any); ok && t["id"] == "add-table" {
				rows, _ := t["rows"].([]any)
				for _, r := range rows {
					row, _ := r.(map[string]any)
					cells, _ := row["cells"].(map[string]any)
					if cells["cluster"] == name {
						id, _ := row["id"].(string)
						return id
					}
				}
			}
			for _, c := range v {
				if got := walk(c); got != "" {
					return got
				}
			}
		case []any:
			for _, c := range v {
				if got := walk(c); got != "" {
					return got
				}
			}
		}
		return ""
	}
	var tree any
	if err := json.Unmarshal(view, &tree); err != nil {
		return ""
	}
	return walk(tree)
}
