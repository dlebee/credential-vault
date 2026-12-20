//go:build fakes

package itest

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// Azure DevOps remotes written with the organization reach the vault:
// with Azure CLI signed in and added as a git source, Git's export has a
// rule for each organization's https://ORG@dev.azure.com/ and
// https://org.visualstudio.com/, and git rewrites both to the vault.
// Before, git sent them straight to Microsoft and the Mac's credential
// manager opened a browser.
func TestScenarioGitAzureOrganizations(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "azure-cli", h.Dist("azure-cli"), nil)
	_ = h.Click("prod", "azure-cli", "azure-sign-in")
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "azure-cli")
		if err != nil {
			return false
		}
		if strings.Contains(string(v), inetfake.EntraUserCode) {
			_ = h.Inet.ApproveEntra()
		}
		return strings.Contains(string(v), "Signed in to Azure")
	})
	h.InstallPlugin("prod", "git", h.Dist("git"), nil)
	_ = h.Click("prod", "git", "add-host-btn")
	src, _ := protocol.NewStringValue("azure-cli")
	push, _ := protocol.NewStringValue("denied")
	h.Approve(1)
	view := h.Event("prod", "git", protocol.UIParams{Kind: protocol.UISubmit, ID: "add-host",
		Values: map[string]protocol.UIValue{"add-source": src, "add-push": push}})
	if !strings.Contains(string(view), `"id":"host:azure-devops"`) {
		t.Fatalf("Azure DevOps not added: %s", view)
	}

	// The one Touch ID also allowed each organization's own host, which the
	// *.visualstudio.com pattern cannot be asked for.
	allowed := map[string]bool{}
	for _, r := range h.Rules("prod") {
		if !r.Blocked {
			allowed[r.Host] = true
		}
	}
	for _, host := range []string{"contoso-lab.visualstudio.com:443", "fabrikam.visualstudio.com:443", "dev.azure.com:443", "app.vssps.visualstudio.com:443"} {
		if !allowed[host] {
			t.Fatalf("%s not allowed: %v", host, allowed)
		}
	}

	export := filepath.Join(h.Root, "exports", "git", "prod.gitconfig")
	var body string
	h.WaitUntil(func() bool {
		b, _ := os.ReadFile(export)
		body = string(b)
		return strings.Contains(body, "insteadOf = https://Contoso-Lab@dev.azure.com/")
	})
	for _, want := range []string{
		"insteadOf = https://dev.azure.com/",
		"insteadOf = https://fabrikam@dev.azure.com/",
		"insteadOf = https://contoso-lab.visualstudio.com/",
		"insteadOf = https://fabrikam.visualstudio.com/",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("export lacks %q:\n%s", want, body)
		}
	}
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return
	}
	for _, in := range []string{
		"https://Contoso-Lab@dev.azure.com/Contoso-Lab/proj/_git/repo",
		"https://fabrikam.visualstudio.com/proj/_git/repo",
	} {
		cmd := exec.Command(gitBin, "-c", "include.path="+export, "ls-remote", "--get-url", in)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1"}
		out, err := cmd.Output()
		if err != nil || !strings.HasPrefix(string(out), "http://127.0.0.1:") {
			t.Fatalf("%s not sent to the vault: %s %v", in, out, err)
		}
	}
}
