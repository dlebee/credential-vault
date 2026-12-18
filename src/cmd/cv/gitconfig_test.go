package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/src/core/vault"
)

func globalGit(t *testing.T) string {
	t.Helper()
	b, _ := os.ReadFile(os.Getenv("GIT_CONFIG_GLOBAL"))
	return string(b)
}

// The engine writes and removes its own include lines in the global git
// config, never anything else, and the check/fix ops see and repair drift.
func TestEngineManagesGitConfigLines(t *testing.T) {
	if gitBin() == "" {
		t.Skip("no git on this machine")
	}
	cfg := os.Getenv("GIT_CONFIG_GLOBAL")
	os.WriteFile(cfg, []byte("[user]\n\tname = Someone\n[include]\n\tpath = /etc/other.gitconfig\n"), 0o600)
	s := ready(t, "git")

	g := vault.Git{HTTPS: true, Global: true, Hosts: []vault.GitHost{{Host: "github.com", Token: "gh"}}}
	if r := s.do(request{Op: "git-set", Vault: "dev", Git: &g}); !r.OK {
		t.Fatalf("git-set: %+v", r)
	}
	c := globalGit(t)
	for _, want := range []string{activeGitPath(), aliasGitPath("dev"), "/etc/other.gitconfig", "name = Someone"} {
		if !strings.Contains(c, want) {
			t.Fatalf("git config lacks %s:\n%s", want, c)
		}
	}
	if r := s.do(request{Op: "git-check", Vault: "dev"}); !r.OK || !allOK(r.Checks) {
		t.Fatalf("check after setup: %+v", r.Checks)
	}

	// Folders instead of all repos: active line goes, the folder line comes.
	g.Global, g.Folders = false, []string{"/tmp/work"}
	if r := s.do(request{Op: "git-set", Vault: "dev", Git: &g}); !r.OK {
		t.Fatalf("git-set folders: %+v", r)
	}
	c = globalGit(t)
	if strings.Contains(c, activeGitPath()) || !strings.Contains(c, `includeIf "gitdir:/tmp/work/"`) || !strings.Contains(c, vaultGitPath("dev")) {
		t.Fatalf("folder scope:\n%s", c)
	}

	// Someone deletes our lines: check says so, fix puts them back.
	exec.Command(gitBin(), "config", "--global", "--remove-section", `includeIf.gitdir:/tmp/work/`).Run()
	if r := s.do(request{Op: "git-check", Vault: "dev"}); allOK(r.Checks) {
		t.Fatalf("check missed a removed line: %+v", r.Checks)
	}
	if r := s.do(request{Op: "git-fix", Vault: "dev"}); !r.OK || !allOK(r.Checks) {
		t.Fatalf("fix: %+v", r)
	}
	if !strings.Contains(globalGit(t), `includeIf "gitdir:/tmp/work/"`) {
		t.Fatal("fix didn't restore the folder line")
	}

	// Removing Git takes every line of ours out, and leaves the rest.
	if r := s.do(request{Op: "git-set", Vault: "dev", Git: &vault.Git{}}); !r.OK {
		t.Fatalf("git-set off: %+v", r)
	}
	c = globalGit(t)
	if strings.Contains(c, gitDir()) {
		t.Fatalf("our lines left behind:\n%s", c)
	}
	if !strings.Contains(c, "/etc/other.gitconfig") || !strings.Contains(c, "name = Someone") {
		t.Fatalf("touched someone else's lines:\n%s", c)
	}
}

func allOK(items []checkItem) bool {
	for _, i := range items {
		if !i.OK {
			return false
		}
	}
	return len(items) > 0
}

func TestKubeCheckAndFix(t *testing.T) {
	s := ready(t, "kube-context")
	if r := s.do(request{Op: "kube-check", Vault: "dev"}); !allOK(r.Checks) {
		t.Fatalf("check: %+v", r.Checks)
	}
	s.do(request{Op: "kube-contexts", Vault: "dev"}) // the refresh started at unlock is done
	time.Sleep(200 * time.Millisecond)
	os.Remove(KubeconfigPath())
	if r := s.do(request{Op: "kube-check", Vault: "dev"}); allOK(r.Checks) {
		t.Fatal("check missed a deleted kubeconfig")
	}
	if r := s.do(request{Op: "kube-fix", Vault: "dev"}); !allOK(r.Checks) {
		t.Fatalf("fix: %+v", r.Checks)
	}
	if _, err := os.Stat(VaultKubeconfigPath("dev")); err != nil {
		t.Fatal("no per-vault kubeconfig:", err)
	}
}

// Azure DevOps organizations get their old <org>.visualstudio.com URLs
// routed, since git can't rewrite *.visualstudio.com.
func TestAzureDevOpsOrgsAreRouted(t *testing.T) {
	s := ready(t, "git")
	g := vault.Git{HTTPS: true, Global: true, Hosts: []vault.GitHost{{Preset: "azure-devops", Token: "az", Orgs: []string{"Gluwa", "marketucan", "gluwa"}}}}
	r := s.do(request{Op: "git-set", Vault: "dev", Git: &g})
	if !r.OK {
		t.Fatalf("git-set: %+v", r)
	}
	b, _ := os.ReadFile(activeGitPath())
	for _, want := range []string{"insteadOf = https://dev.azure.com/", "insteadOf = https://gluwa.visualstudio.com/", "insteadOf = https://marketucan.visualstudio.com/"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("active.gitconfig lacks %q:\n%s", want, b)
		}
	}
	if strings.Count(string(b), "gluwa.visualstudio.com/\"]") != 1 {
		t.Fatalf("duplicate org:\n%s", b)
	}
	bad := vault.Git{HTTPS: true, Hosts: []vault.GitHost{{Preset: "azure-devops", Token: "az", Orgs: []string{"evil.com/x"}}}}
	if r := s.do(request{Op: "git-set", Vault: "dev", Git: &bad}); r.OK {
		t.Fatal("accepted a bad organization name")
	}
	gh := vault.Git{HTTPS: true, Hosts: []vault.GitHost{{Preset: "github", Token: "gh", Orgs: []string{"x"}}}}
	if r := s.do(request{Op: "git-set", Vault: "dev", Git: &gh}); r.OK {
		t.Fatal("accepted organizations on GitHub")
	}
}
