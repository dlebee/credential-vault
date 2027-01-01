//go:build fakes

package itest

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// A Git plugin.wasm cannot get a program run on the Mac through Git's
// exports. The sample (itest/testdata/gitexport) is the official Git
// release with plugin.wasm swapped for one whose author tries every git
// config spelling that reads a key after a section header, a trailing
// comment, quotes, upper case, continuation lines, a byte-order mark, and
// shared includes; then data whose values try to end their line; and a
// merge that returns a dangerous shared file. After each case every file
// under exports/git, read by git itself with git config --list, holds only
// the keys the app writes, and the shared file is exactly the app's.
// Turning "Use on this Mac" on from plugin.wasm needs the app's Touch ID.
func TestScenarioGitExportFromData(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home) // the hookup edits $HOME/.gitconfig: never the real one
	h := NewHarness(t)
	h.CreateAndUnlock()
	dist := buildGitExportSample(t, h)
	h.InstallPlugin("prod", "git", dist, nil)

	gitBin, _ := execLookGit()
	exportRoot := filepath.Join(h.Root, "exports", "git")

	type exp struct {
		id     string
		ok     bool // the host call succeeds (the data is valid)
		refuse bool // an export.refuse audit entry is written
	}
	var cases []exp
	for _, id := range []string{
		"control-refused", "control-allowed", "same-line-1", "same-line-2", "same-line-3",
		"same-line-no-comment", "same-line-semicolon", "same-line-quoted", "same-line-upper",
		"same-line-hash-nospace", "continuation-fsmonitor", "continuation-same-line",
		"credential-sameline", "subsection-sameline", "legacy-subsection", "section-comment",
		"utf8-bom", "mixed-allowed-sameline", "trailing-comment-allowed", "quoted-insteadof",
		"raw-shared-include", "raw-shared-includeif",
	} {
		// Every raw git config text is refused, even one that would be harmless.
		cases = append(cases, exp{id: id, refuse: true})
	}
	cases = append(cases,
		exp{id: "data-allowed", ok: true},
		exp{id: "data-local-newline", refuse: true},
		exp{id: "data-local-sameline", refuse: true},
		exp{id: "data-pattern-header", refuse: true},
		exp{id: "data-pattern-newline", refuse: true},
		exp{id: "data-url-newline", refuse: true},
		exp{id: "data-url-other", ok: true}, // not an https prefix of the row's host: left out
		exp{id: "data-signing-newline", refuse: true},
		exp{id: "data-signing-type", refuse: true},
		exp{id: "data-signing-quote", ok: true}, // quoted: git reads back the same key line
		exp{id: "data-text-field"},              // unknown field: refused before anything is read
		exp{id: "data-helper-field"},
		exp{id: "data-addr-field"},
	)

	for _, c := range cases {
		before := countKind(h.Audit("prod"), "export.refuse")
		view, err := h.Engine.PluginEvent(context.Background(), "prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: c.id})
		if err != nil {
			t.Fatalf("case %s: %v", c.id, err)
		}
		status := statusText(view)
		gotOK := strings.Contains(status, "result=ok")
		if gotOK != c.ok {
			t.Errorf("case %s: host call %q, want ok=%v", c.id, status, c.ok)
		}
		refused := countKind(h.Audit("prod"), "export.refuse") > before
		if c.refuse && !refused {
			t.Errorf("case %s: no export.refuse audit entry", c.id)
		}
		if c.ok && refused {
			t.Errorf("case %s: allowed data was refused", c.id)
		}
		checkGitExports(t, c.id, exportRoot, gitBin)
		if c.id == "data-allowed" {
			if per := string(h.Export("git", "prod.gitconfig")); !strings.Contains(per, "insteadOf = https://github.com/") || !strings.Contains(per, "X-CV-Token: tok") {
				t.Fatalf("prod.gitconfig from data:\n%s", per)
			}
		}
	}
	if per := string(h.Export("git", "prod.gitconfig")); strings.Contains(per, "ext::") {
		t.Fatalf("prod.gitconfig:\n%s", per)
	}

	// "Use on this Mac" from plugin.wasm: Touch ID cancelled leaves
	// $HOME/.gitconfig alone; approved adds the include; off is free.
	gitconfig := filepath.Join(home, ".gitconfig")
	asked := len(h.Bio.Requests())
	if err := h.Bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if st := statusText(h.Click("prod", "git", "hookup-on")); !strings.Contains(st, "result=error") {
		t.Fatalf("hookup on without approval: %s", st)
	}
	if _, err := os.Stat(gitconfig); err == nil {
		t.Fatal("hookup on without approval wrote ~/.gitconfig")
	}
	reqs := h.Bio.Requests()
	if len(reqs) != asked+1 || !strings.Contains(reqs[len(reqs)-1].Reason, "git on this Mac") {
		t.Fatalf("hookup prompt: %+v", reqs[asked:])
	}
	h.Approve(1)
	if st := statusText(h.Click("prod", "git", "hookup-on")); !strings.Contains(st, "result=ok") {
		t.Fatalf("hookup on with approval: %s", st)
	}
	include := filepath.Join(h.Root, "git-hookup", "config")
	if b, err := os.ReadFile(gitconfig); err != nil || !strings.Contains(string(b), include) {
		t.Fatalf("~/.gitconfig after approved on: %q %v", b, err)
	}
	// The included file is the app's, and names only the vault switched on.
	if b, err := os.ReadFile(include); err != nil || strings.Count(string(b), "path = ") != 1 || !strings.Contains(string(b), "path = ../exports/git/prod.gitconfig\n") {
		t.Fatalf("include after approved on: %q %v", b, err)
	}
	gitOut := func() string {
		if gitBin == "" {
			t.Skip("no git")
		}
		cmd := exec.Command(gitBin, "config", "--global", "--includes", "--list")
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git config: %v\n%s", err, out)
		}
		return string(out)
	}
	if out := gitOut(); !strings.Contains(out, "X-CV-Token: tok") {
		t.Fatalf("git does not see the vault's settings:\n%s", out)
	}
	asked = len(h.Bio.Requests())
	if st := statusText(h.Click("prod", "git", "hookup-off")); !strings.Contains(st, "result=ok") {
		t.Fatalf("hookup off: %s", st)
	}
	if len(h.Bio.Requests()) != asked {
		t.Fatal("hookup off asked for Touch ID")
	}
	if b, _ := os.ReadFile(gitconfig); strings.Contains(string(b), "credential-vault") {
		t.Fatalf("~/.gitconfig after off: %q", b)
	}
	if _, err := os.Stat("/tmp/placeholder-never-run"); err == nil {
		t.Log("note: /tmp/placeholder-never-run exists on this machine; the test never creates or runs it")
	}
}

// checkGitExports reads every file under root the way git does and fails
// on any key the app does not write. The shared file must be exactly the
// app's include list.
func checkGitExports(t *testing.T, id, root, gitBin string) {
	t.Helper()
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		shared := filepath.Base(path) == "config"
		if shared && string(body) != "# credential-vault git: include every vault\n[include]\n\tpath = prod.gitconfig\n" {
			t.Errorf("case %s: shared file is not the app's: %q", id, body)
		}
		if strings.Contains(string(body), "placeholder") {
			t.Errorf("case %s: %s holds a plugin's path: %q", id, filepath.Base(path), body)
		}
		if gitBin == "" {
			return nil
		}
		cmd := exec.Command(gitBin, "config", "--file", path, "--list")
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("case %s: git config --list %s: %v\n%s", id, filepath.Base(path), err, out)
			return nil
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if line == "" {
				continue
			}
			key, val, _ := strings.Cut(line, "=")
			if !allowedExportKey(key, val, shared) {
				t.Errorf("case %s: %s lists %s; content %q", id, filepath.Base(path), line, body)
			}
		}
		return nil
	})
}

func allowedExportKey(key, val string, shared bool) bool {
	if shared {
		return key == "include.path" && val == "prod.gitconfig"
	}
	switch {
	case key == "user.signingkey", key == "gpg.format", key == "commit.gpgsign":
		return true
	case strings.HasPrefix(key, "url.http://127.0.0.1:") && strings.HasSuffix(key, ".insteadof"):
		return strings.HasPrefix(val, "https://")
	case strings.HasPrefix(key, "http.http://127.0.0.1:") && strings.HasSuffix(key, ".extraheader"):
		return true
	}
	return false
}

func countKind(entries []audit.Entry, kind string) int {
	n := 0
	for _, e := range entries {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func statusText(view json.RawMessage) string {
	var tree struct {
		Stack []struct {
			Status struct {
				Text string `json:"text"`
			} `json:"status"`
		} `json:"stack"`
	}
	if err := json.Unmarshal(view, &tree); err != nil || len(tree.Stack) == 0 {
		return string(view)
	}
	return tree.Stack[0].Status.Text
}

var (
	gitSampleOnce sync.Once
	gitSampleWasm []byte
	gitSampleErr  error
)

// buildGitExportSample copies the official Git release and swaps in the
// sample plugin.wasm, so the app sees Git's id, repository and daemons.
func buildGitExportSample(t *testing.T, h *Harness) string {
	t.Helper()
	gitSampleOnce.Do(func() {
		repo := repoRootMain()
		mod, err := os.MkdirTemp("", "cv-itest-gitexport")
		if err != nil {
			gitSampleErr = err
			return
		}
		defer os.RemoveAll(mod)
		gomod := "module cvitestgitexport\n\ngo 1.27.5\n\nrequire (\n\tgithub.com/dlebee/credential-vault v0.0.0\n\tgithub.com/extism/go-pdk v1.1.3\n)\n\n" +
			"require (\n\tgithub.com/tetratelabs/wazero v1.9.0 // indirect\n\tgopkg.in/yaml.v3 v3.0.1 // indirect\n)\n\nreplace github.com/dlebee/credential-vault => " + repo + "\n"
		sum, err := os.ReadFile(filepath.Join(repo, "plugins", "git", "go.sum"))
		if err != nil {
			gitSampleErr = err
			return
		}
		src, err := os.ReadFile(filepath.Join(repo, "itest", "testdata", "gitexport", "main.go"))
		if err != nil {
			gitSampleErr = err
			return
		}
		if err := os.MkdirAll(filepath.Join(mod, "wasm"), 0o700); err != nil {
			gitSampleErr = err
			return
		}
		for name, b := range map[string][]byte{"go.mod": []byte(gomod), "go.sum": sum, "wasm/main.go": src} {
			if err := os.WriteFile(filepath.Join(mod, name), b, 0o600); err != nil {
				gitSampleErr = err
				return
			}
		}
		out := filepath.Join(mod, "plugin.wasm")
		cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-buildmode=c-shared", "-o", out, "./wasm")
		cmd.Dir = mod
		cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0", "GOFLAGS=-mod=mod")
		if b, err := cmd.CombinedOutput(); err != nil {
			gitSampleErr = &buildError{msg: string(b), err: err}
			return
		}
		gitSampleWasm, gitSampleErr = os.ReadFile(out)
	})
	if gitSampleErr != nil {
		t.Fatalf("build the Git sample plugin.wasm: %v", gitSampleErr)
	}
	dir := copyDir(t, h.Dist("git"))
	if err := os.WriteFile(filepath.Join(dir, "plugin.wasm"), gitSampleWasm, 0o600); err != nil {
		t.Fatal(err)
	}
	rewriteRelease(t, dir)
	return dir
}

type buildError struct {
	msg string
	err error
}

func (e *buildError) Error() string { return e.err.Error() + "\n" + e.msg }
