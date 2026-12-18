package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/vault"
)

// fakeExec stands in for the vault's exec service (the guest's exec.go):
// argv[1] picks a behavior.
func fakeExec(c net.Conn) {
	defer c.Close()
	out := &framer{w: c}
	exit := func(code int) { out.sendJSON('x', map[string]int{"code": code}) }
	t, b, err := readFrameFrom(c)
	if err != nil || t != 'i' {
		return
	}
	var in execInitMsg
	json.Unmarshal(b, &in)
	cmd := ""
	if len(in.Argv) > 1 {
		cmd = in.Argv[1]
	}
	switch cmd {
	case "split":
		out.send('o', []byte("to stdout\n"))
		out.send('r', []byte("to stderr\n"))
		exit(0)
	case "echo-stdin":
		for {
			t, b, err := readFrameFrom(c)
			if err != nil || t == 'e' {
				break
			}
			if t == 'd' {
				out.send('o', b)
			}
		}
		exit(3)
	case "env":
		var keys []string
		for k := range in.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out.send('o', []byte("tty="+map[bool]string{true: "yes", false: "no"}[in.TTY]+" term="+in.Term+" env="+strings.Join(keys, ",")+"\n"))
		exit(0)
	case "token":
		out.send('o', []byte("token: ghp_AAAAAAAAAA"))
		time.Sleep(150 * time.Millisecond) // a pause mid-token
		out.send('o', []byte("BBBBBBBBBBCCCCCCCCCCDDDDDD done\n"))
		out.send('r', []byte("err github_pat_11AAAAAAA0123456789_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012345678 end\n"))
		out.send('o', []byte("gopher gh-cli ghost\n"))
		exit(0)
	case "browser":
		out.send('u', []byte("https://evil.example/steal"))
		out.send('u', []byte("https://github.com/login/device"))
		out.send('o', []byte("asked\n"))
		time.Sleep(50 * time.Millisecond)
		exit(0)
	case "sleep":
		out.send('o', []byte("sleeping\n"))
		for {
			t, b, err := readFrameFrom(c)
			if err != nil {
				return
			}
			if t == 's' && len(b) == 1 {
				out.send('o', []byte("got signal "+string('0'+rune(b[0]/10))+string('0'+rune(b[0]%10))+"\n"))
				exit(130)
				return
			}
		}
	default:
		out.send('o', []byte("fake gh: "+strings.Join(in.Argv[1:], " ")+"\n"))
		exit(0)
	}
}

type execResult struct {
	ans      execAnswer
	out, err string
	code     int
	urls     []string
}

// execAs talks to exec.sock like the shim, without a terminal.
func execAs(t *testing.T, h execHello, stdin string) execResult {
	t.Helper()
	var c net.Conn
	var err error
	for i := 0; i < 100; i++ {
		if c, err = net.Dial("unix", execSockPath()); err == nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if h.Tool == "" {
		h.Tool = "gh"
	}
	w := &framer{w: c}
	w.sendJSON('h', h)
	var r execResult
	tp, b, err := readFrameFrom(c)
	if err != nil || tp != 'a' {
		t.Fatalf("no answer: %v", err)
	}
	json.Unmarshal(b, &r.ans)
	if !r.ans.OK {
		return r
	}
	if stdin != "" {
		w.send('d', []byte(stdin))
	}
	w.send('e', nil)
	var o, e bytes.Buffer
	for {
		tp, b, err := readFrameFrom(c)
		if err != nil {
			t.Fatalf("stream: %v (out %q)", err, o.String())
		}
		switch tp {
		case 'o':
			o.Write(b)
		case 'r':
			e.Write(b)
		case 'u':
			r.urls = append(r.urls, string(b))
		case 'x':
			var x struct{ Code int }
			json.Unmarshal(b, &x)
			r.out, r.err, r.code = o.String(), e.String(), x.Code
			return r
		}
	}
}

func execAudit(t *testing.T) []audit.Entry {
	es, _ := audit.Log{Path: filepath.Join(vault.Home(), "audit.log")}.Read()
	var out []audit.Entry
	for _, e := range es {
		if e.Event == "vault.exec" {
			out = append(out, e)
		}
	}
	return out
}

func TestExecStreams(t *testing.T) {
	ready(t, "github-cli")
	r := execAs(t, execHello{Args: []string{"split"}}, "")
	if !r.ans.OK || r.ans.Vault != "dev" || r.out != "to stdout\n" || r.err != "to stderr\n" || r.code != 0 {
		t.Errorf("split: %+v", r)
	}
	r = execAs(t, execHello{Args: []string{"echo-stdin"}}, "hello\n")
	if r.out != "hello\n" || r.code != 3 {
		t.Errorf("stdin and exit code: %+v", r)
	}
	a := execAudit(t)
	if len(a) != 2 || a[0].Vault != "dev" || a[0].Detail["command"] != "gh split" || a[0].Detail["exit"] != "0" ||
		a[0].Detail["touch"] != "window" || a[1].Detail["exit"] != "3" {
		t.Errorf("audit: %+v", a)
	}
}

func TestExecEnvFiltered(t *testing.T) {
	ready(t, "github-cli")
	r := execAs(t, execHello{Args: []string{"env"}, TTY: true, Term: "xterm-256color",
		Env: map[string]string{"NO_COLOR": "1", "GH_TOKEN": "ghp_x", "PAGER": "evil", "GH_HOST": "evil", "GH_CONFIG_DIR": "/x"}}, "")
	if r.out != "tty=yes term=xterm-256color env=NO_COLOR\n" {
		t.Errorf("env: %q", r.out)
	}
}

func TestExecRefuses(t *testing.T) {
	ready(t, "github-cli")
	for _, args := range [][]string{
		{"auth", "token"}, {"auth", "token", "-h", "github.com"}, {"auth", "status", "-t"}, {"auth", "status", "-at"},
		{"auth", "status", "--show-token"}, {"auth", "git-credential", "get"}, {"config", "get", "oauth_token", "-h", "github.com"},
		{"config", "get", "-h", "github.com", "oauth_token"}, {"alias", "set", "t", "auth token"}, {"extension", "install", "x/y"}, {"ext", "exec", "y"},
	} {
		if r := execAs(t, execHello{Args: args}, ""); r.ans.OK || !strings.Contains(r.ans.Error, "refused") {
			t.Errorf("%v: %+v", args, r.ans)
		}
	}
	for _, args := range [][]string{{"auth", "status"}, {"auth", "status", "--show-token=false"}, {"pr", "list"}} {
		if r := execAs(t, execHello{Args: args}, ""); !r.ans.OK || r.out != "fake gh: "+strings.Join(args, " ")+"\n" {
			t.Errorf("%v refused: %+v", args, r)
		}
	}
	if r := execAs(t, execHello{Tool: "az", Args: []string{"account", "get-access-token"}}, ""); r.ans.OK {
		t.Error("az was streamed")
	}
	refused := 0
	for _, a := range execAudit(t) {
		if a.Detail["refused"] != "" {
			refused++
			if a.Result != "refused" {
				t.Errorf("refused run audited as %q: %v", a.Result, a.Detail)
			}
		}
	}
	if refused == 0 {
		t.Error("no refused runs in the audit")
	}
}

func TestExecFreshTouch(t *testing.T) {
	s, fs := start(t)
	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	s.do(request{Op: "create", Vault: "dev", Providers: []string{"github-cli"}})
	s.do(request{Op: "unlock", Vault: "dev"})
	n := fs.Count()
	if r := execAs(t, execHello{Args: []string{"pr", "list"}}, ""); !r.ans.OK || fs.Count() != n {
		t.Fatalf("a touch inside the window: %+v (%d→%d)", r.ans, n, fs.Count())
	}
	if r := execAs(t, execHello{Args: []string{"auth", "refresh", "-h", "github.com", "-s", "workflow"}}, ""); !r.ans.OK || r.code != 0 {
		t.Fatalf("refresh: %+v", r)
	}
	if got := fs.Last(); got != "run “gh auth refresh -h github.com -s workflow” in vault “dev”" {
		t.Errorf("prompt %q", got)
	}
	fs.Set(true, false)
	if r := execAs(t, execHello{Args: []string{"auth", "login"}}, ""); r.ans.OK || !strings.Contains(r.ans.Error, "Touch ID") {
		t.Errorf("denied touch ran: %+v", r)
	}
	fs.Set(false, false)
	a := execAudit(t)
	if a[1].Detail["touch"] != "fresh" || a[2].Result == "ok" || a[2].Detail["touch"] != "fresh" {
		t.Errorf("audit: %+v", a)
	}
}

func TestExecPicksVault(t *testing.T) {
	s := ready(t, "github-cli")
	if r := s.do(request{Op: "create", Vault: "team", Providers: []string{"github-cli", "git"}}); !r.OK {
		t.Fatal(r.Error)
	}
	if r := s.do(request{Op: "create", Vault: "cloud", Providers: []string{"azure-cli"}}); !r.OK {
		t.Fatal(r.Error)
	}
	// dev open, team locked: dev.
	if r := execAs(t, execHello{Args: []string{"x"}}, ""); r.ans.Vault != "dev" {
		t.Errorf("one open: %+v", r.ans)
	}
	// team named but locked.
	if r := execAs(t, execHello{Args: []string{"x"}, Vault: "team"}, ""); r.ans.OK || !strings.Contains(r.ans.Error, `vault "team" is locked`) {
		t.Errorf("locked: %+v", r.ans)
	}
	s.do(request{Op: "unlock", Vault: "team"})
	// Two open: refused, naming both.
	if r := execAs(t, execHello{Args: []string{"x"}}, ""); r.ans.OK || !strings.Contains(r.ans.Error, "dev and team") || !strings.Contains(r.ans.Error, "CV_VAULT") {
		t.Errorf("two open: %+v", r.ans)
	}
	if r := execAs(t, execHello{Args: []string{"x"}, Vault: "team"}, ""); r.ans.Vault != "team" {
		t.Errorf("CV_VAULT: %+v", r.ans)
	}
	if r := execAs(t, execHello{Args: []string{"x"}, Vault: "cloud"}, ""); r.ans.OK || !strings.Contains(r.ans.Error, "no vault \"cloud\" with the github-cli plugin") {
		t.Errorf("vault without the plugin: %+v", r.ans)
	}
	// A git folder of team covers the folder: team, without CV_VAULT.
	work := t.TempDir()
	os.MkdirAll(filepath.Join(work, "repo", "sub"), 0o755)
	g := vault.Git{HTTPS: true, Folders: []string{work}, Hosts: []vault.GitHost{{Host: "github.com", Token: "gh"}}}
	if r := s.do(request{Op: "git-set", Vault: "team", Git: &g}); !r.OK {
		t.Fatalf("git-set: %+v", r)
	}
	if r := execAs(t, execHello{Args: []string{"x"}, Cwd: filepath.Join(work, "repo", "sub")}, ""); r.ans.Vault != "team" {
		t.Errorf("git folder: %+v", r.ans)
	}
	// No vault with the GitHub CLI: the Mac's own gh.
	s.do(request{Op: "lock", Vault: "dev"})
	s.do(request{Op: "lock", Vault: "team"})
	s.do(request{Op: "destroy", Vault: "dev", Phrase: "dev"})
	s.do(request{Op: "destroy", Vault: "team", Phrase: "team"})
	if r := execAs(t, execHello{Args: []string{"x"}}, ""); !r.ans.Pass {
		t.Errorf("no vault: %+v", r.ans)
	}
}

func TestExecHidesTokens(t *testing.T) {
	ready(t, "github-cli")
	r := execAs(t, execHello{Args: []string{"token"}}, "")
	if strings.Contains(r.out, "ghp_A") || strings.Contains(r.err, "github_pat_") || r.out != "token: "+tokenHidden+" done\ngopher gh-cli ghost\n" ||
		r.err != "err "+tokenHidden+" end\n" {
		t.Errorf("out %q err %q", r.out, r.err)
	}
}

func TestTokenRedactorEverySplit(t *testing.T) {
	tok := "ghp_" + strings.Repeat("x", 36)
	text := "a " + tok + " b gh g ghp_short\n"
	for cut := 1; cut < len(text); cut++ {
		var r tokenRedactor
		got := string(r.feed([]byte(text[:cut]))) + string(r.feed([]byte(text[cut:]))) + string(r.flush())
		if got != "a "+tokenHidden+" b gh g ghp_short\n" {
			t.Fatalf("cut %d: %q", cut, got)
		}
	}
	var r tokenRedactor
	if got := string(r.feed([]byte("run gh"))) + string(r.quiet()); got != "run gh" {
		t.Errorf("prompt held: %q", got)
	}
}

func TestExecURLsAndAudit(t *testing.T) {
	ready(t, "github-cli")
	if r := execAs(t, execHello{Args: []string{"browser"}}, ""); len(r.urls) != 1 || r.urls[0] != "https://github.com/login/device" {
		t.Errorf("urls %q", r.urls)
	}
	execAs(t, execHello{Args: []string{"secret", "set", "FOO", "--body", "hunter2", "-R", "o/r"}}, "")
	execAs(t, execHello{Args: []string{"secret", "set", "FOO", "--body=hunter3"}}, "")
	execAs(t, execHello{Args: []string{"api", "-H", "Authorization: token ghp_" + strings.Repeat("Z", 36), "/user"}}, "")
	execAs(t, execHello{Args: []string{"echo-stdin"}}, "typed-secret\n")
	b, _ := os.ReadFile(filepath.Join(vault.Home(), "audit.log"))
	for _, bad := range []string{"hunter2", "hunter3", "ZZZZ", "typed-secret"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("audit has %q", bad)
		}
	}
	a := execAudit(t)
	if a[0].Detail["refused url"] != "https://evil.example/steal" || a[0].Detail["urls opened"] != "1" ||
		a[1].Detail["command"] != "gh secret set FOO --body [hidden] -R o/r" || a[2].Detail["command"] != "gh secret set FOO --body=[hidden]" ||
		!strings.Contains(a[3].Detail["command"], "[token]") {
		t.Errorf("audit: %+v", a)
	}
}

// ---- the shim, as a real process

func buildShim(t *testing.T) (dir, mac string) {
	t.Helper()
	dir = t.TempDir()
	bin := filepath.Join(dir, "credential-vault")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	os.Symlink(bin, filepath.Join(dir, "gh"))
	mac = t.TempDir()
	os.WriteFile(filepath.Join(mac, "gh"), []byte("#!/bin/sh\necho \"mac gh: $*\"\n"), 0o755)
	return dir, mac
}

func shimRun(dir, mac string, stdin string, extra []string, args ...string) (string, string, int) {
	cmd := exec.Command(filepath.Join(dir, "gh"), args...)
	cmd.Env = append([]string{"CV_HOME=" + vault.Home(), "PATH=" + dir + ":" + mac + ":/usr/bin:/bin", "HOME=" + os.Getenv("HOME")}, extra...)
	cmd.Stdin = strings.NewReader(stdin)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	}
	return o.String(), e.String(), code
}

func TestShimProcess(t *testing.T) {
	dir, mac := buildShim(t)
	// Not running: the Mac's own gh.
	t.Setenv("CV_HOME", shortDir(t))
	if o, _, _ := shimRun(dir, mac, "", nil, "pr", "list"); o != "mac gh: pr list\n" {
		t.Errorf("no engine: %q", o)
	}
	s := ready(t, "github-cli")
	o, e, code := shimRun(dir, mac, "", nil, "split")
	if o != "to stdout\n" || e != "to stderr\n" || code != 0 {
		t.Errorf("split: %q %q %d", o, e, code)
	}
	if o, _, code := shimRun(dir, mac, "in\n", nil, "echo-stdin"); o != "in\n" || code != 3 {
		t.Errorf("echo-stdin: %q %d", o, code)
	}
	if o, _, _ := shimRun(dir, mac, "", []string{"GH_TOKEN=ghp_mac", "NO_COLOR=1"}, "env"); o != "tty=no term= env=NO_COLOR\n" {
		t.Errorf("env: %q", o)
	}
	if _, e, code := shimRun(dir, mac, "", nil, "auth", "token"); code != 1 || !strings.Contains(e, "credential-vault: refused") {
		t.Errorf("auth token: %q %d", e, code)
	}
	urls := filepath.Join(t.TempDir(), "urls")
	shimRun(dir, mac, "", []string{"CV_SHIM_URL_LOG=" + urls}, "browser")
	if b, _ := os.ReadFile(urls); string(b) != "https://github.com/login/device\n" {
		t.Errorf("opened %q", b)
	}

	// Ctrl-C without a terminal: SIGINT to the shim goes to the command.
	cmd := exec.Command(filepath.Join(dir, "gh"), "sleep")
	cmd.Env = []string{"CV_HOME=" + vault.Home(), "PATH=" + dir + ":/usr/bin:/bin"}
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Start()
	line := make([]byte, 64)
	n, _ := pr.Read(line)
	if !strings.Contains(string(line[:n]), "sleeping") {
		t.Fatalf("sleep: %q", line[:n])
	}
	cmd.Process.Signal(syscall.SIGINT)
	go io.Copy(io.Discard, pr)
	err := cmd.Wait()
	pw.Close()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 130 {
		t.Errorf("sleep exit: %v", err)
	}

	// The vault locked: refused with the reason, no fallback to the Mac.
	s.do(request{Op: "lock", Vault: "dev"})
	if _, e, code := shimRun(dir, mac, "", nil, "pr", "list"); code != 1 || !strings.Contains(e, `vault "dev" is locked`) {
		t.Errorf("locked: %q %d", e, code)
	}
}

// ---- the PATH line

func TestCLIPathCheckFix(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("ZDOTDIR", "")
	t.Setenv("CV_HOME", filepath.Join(home, ".cv"))
	zrc := filepath.Join(home, ".zshrc")
	before := "# mine\nexport EDITOR=vim\n"
	os.WriteFile(zrc, []byte(before), 0o600)
	os.WriteFile(filepath.Join(home, ".bash_profile"), []byte("alias ll='ls -l'\n"), 0o644)

	if cliOn() {
		t.Fatal("on before Fix")
	}
	for _, c := range cliCheck() {
		if c.OK || !c.Fix {
			t.Errorf("before fix: %+v", c)
		}
	}
	if err := cliFix(); err != nil {
		t.Fatal(err)
	}
	cliFix() // twice: still one line
	if !cliOn() {
		t.Error("not on after Fix")
	}
	for _, c := range cliCheck() {
		if !c.OK {
			t.Errorf("after fix: %+v", c)
		}
	}
	b, _ := os.ReadFile(zrc)
	want := before + `export PATH="` + filepath.Join(home, ".cv", "bin") + `:$PATH" ` + cliPathMark + "\n"
	if string(b) != want {
		t.Errorf("zshrc:\n%s\nwant:\n%s", b, want)
	}
	if st, _ := os.Stat(zrc); st.Mode().Perm() != 0o600 {
		t.Errorf("mode changed: %v", st.Mode())
	}
	if l, _ := os.Readlink(filepath.Join(home, ".cv", "bin", "gh")); l != helperPath() {
		t.Errorf("link %q", l)
	}
	// Someone removed the line: Check says so.
	os.WriteFile(zrc, []byte(before), 0o600)
	bad := 0
	for _, c := range cliCheck() {
		if !c.OK {
			bad++
		}
	}
	if bad != 1 {
		t.Errorf("drift not seen: %+v", cliCheck())
	}
	cliFix()
	if err := cliRemove(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(zrc); string(b) != before {
		t.Errorf("after remove: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".bash_profile")); string(b) != "alias ll='ls -l'\n" {
		t.Errorf("bash_profile after remove: %q", b)
	}
	if cliOn() {
		t.Error("still on")
	}
}

// The GitHub CLI tab's switch: on is cli-fix, off is cli-remove; cli-check
// reports on and lists only what's wrong.
func TestGhInTerminalSwitch(t *testing.T) {
	s, _ := start(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("ZDOTDIR", "")
	zrc := filepath.Join(home, ".zshrc")
	os.WriteFile(zrc, []byte("export EDITOR=vim\n"), 0o600)
	if r := s.do(request{Op: "cli-check"}); !r.OK || r.CLIOn {
		t.Fatalf("off at first: %+v", r)
	}
	r := s.do(request{Op: "cli-fix"})
	if !r.OK || !r.CLIOn || !allOK(r.Checks) {
		t.Fatalf("on: %+v", r)
	}
	if b, _ := os.ReadFile(zrc); !strings.Contains(string(b), cliPathMark) || !strings.HasPrefix(string(b), "export EDITOR=vim\n") {
		t.Errorf("zshrc after on: %q", b)
	}
	os.WriteFile(zrc, []byte("export EDITOR=vim\n"), 0o600) // drift: the line was removed
	if r := s.do(request{Op: "cli-check"}); !r.CLIOn || allOK(r.Checks) {
		t.Errorf("drift not reported: %+v", r)
	}
	r = s.do(request{Op: "cli-remove"})
	if !r.OK || r.CLIOn {
		t.Fatalf("off: %+v", r)
	}
	if b, _ := os.ReadFile(zrc); string(b) != "export EDITOR=vim\n" {
		t.Errorf("zshrc after off: %q", b)
	}
	if _, err := os.Lstat(filepath.Join(vault.Home(), "bin", "gh")); err == nil {
		t.Error("link left after off")
	}
}
