//go:build darwin && integration

package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/dlebee/credential-vault/src/core/vault"
	"golang.org/x/sys/unix"
)

// macPTY opens a terminal pair on the Mac for the shim's side.
func macPTY(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fd := int(m.Fd())
	unix.IoctlSetInt(fd, unix.TIOCPTYGRANT, 0)
	unix.IoctlSetInt(fd, unix.TIOCPTYUNLK, 0)
	var name [128]byte
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))); e != 0 {
		t.Fatal(e)
	}
	s, err := os.OpenFile(string(name[:bytes.IndexByte(name[:], 0)]), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return m, s
}

type ptyRun struct {
	t   *testing.T
	m   *os.File
	cmd *exec.Cmd
	mu  sync.Mutex
	out bytes.Buffer
}

func (p *ptyRun) text() string { p.mu.Lock(); defer p.mu.Unlock(); return p.out.String() }

func (p *ptyRun) waitFor(sub string, d time.Duration) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if strings.Contains(p.text(), sub) {
			return true
		}
	}
	return false
}

func (p *ptyRun) exit() int {
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case err := <-done:
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		return 0
	case <-time.After(30 * time.Second):
		p.t.Fatalf("still running:\n%s", p.text())
		return -1
	}
}

// The real GitHub CLI (the pinned gh, from the local cache) in a real
// vault, run from the Mac through the shim: piped and on a terminal.
func TestGhFromTheMacInRealVault(t *testing.T) {
	s, fs := realEngine(t, "cvx")
	servePins(t, "github-cli")
	if r := s.do(request{Op: "create", Vault: "x"}); !r.OK {
		t.Fatal(r.Error)
	}
	if r := s.do(request{Op: "unlock", Vault: "x"}); !r.OK {
		t.Fatal(r.Error)
	}
	addPlugins(t, s, "x", "github-cli")

	dir, mac := buildShim(t)
	urls := filepath.Join(t.TempDir(), "urls")
	env := func(extra ...string) []string {
		return append([]string{"CV_HOME=" + vault.Home(), "PATH=" + dir + ":" + mac + ":/usr/bin:/bin", "HOME=" + t.TempDir(), "CV_SHIM_URL_LOG=" + urls}, extra...)
	}
	run := func(extra []string, args ...string) (string, string, int) {
		cmd := exec.Command(filepath.Join(dir, "gh"), args...)
		cmd.Env = env(extra...)
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		err := cmd.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		return o.String(), e.String(), code
	}

	// Piped.
	o, e, code := run(nil, "--version")
	t.Logf("gh --version: %q", o)
	if code != 0 || !strings.HasPrefix(o, "gh version "+manifest["github-cli"].Version) {
		t.Fatalf("--version: %q %q %d", o, e, code)
	}
	o, e, code = run([]string{"GH_TOKEN=ghp_" + strings.Repeat("Q", 36), "GITHUB_TOKEN=x", "GH_HOST=evil.example"}, "auth", "status")
	t.Logf("gh auth status: exit %d, %q", code, strings.TrimSpace(o+e))
	if code != 1 || !strings.Contains(o+e, "not logged into any GitHub hosts") {
		t.Errorf("auth status (a token set on the Mac must not reach the vault): %q %q %d", o, e, code)
	}
	if _, e, code := run(nil, "auth", "token"); code != 1 || !strings.Contains(e, "refused") {
		t.Errorf("auth token: %q %d", e, code)
	}
	if o, _, code := run(nil, "help", "environment"); code != 0 || !strings.Contains(o, "GH_TOKEN") {
		t.Errorf("help: %d %q", code, o)
	}
	// Changing the sign-in asks a fresh Touch ID (logout exits at once: no hosts).
	n := fs.Count()
	o, e, code = run(nil, "auth", "logout", "-h", "github.com")
	t.Logf("piped auth logout: exit %d, %q", code, strings.TrimSpace(o+e))
	if fs.Count() != n+1 || fs.Last() != "run “gh auth logout -h github.com” in vault “x”" {
		t.Errorf("fresh touch prompt %q (%d→%d)", fs.Last(), n, fs.Count())
	}
	fs.Set(true, false)
	if _, e, code := run(nil, "auth", "logout"); code != 1 || !strings.Contains(e, "Touch ID wasn't approved") {
		t.Errorf("denied touch: %q %d", e, code)
	}
	fs.Set(false, false)

	// On a terminal: gh asks its questions, Ctrl-C cancels.
	m, sl := macPTY(t)
	unix.IoctlSetWinsize(int(m.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 40, Col: 100})
	cmd := exec.Command(filepath.Join(dir, "gh"), "auth", "login", "-h", "github.com", "-p", "https", "-w")
	cmd.Env = env("TERM=xterm-256color")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = sl, sl, sl
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sl.Close()
	p := &ptyRun{t: t, m: m, cmd: cmd}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := m.Read(buf)
			p.mu.Lock()
			p.out.Write(buf[:n])
			p.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { cmd.Process.Kill(); m.Close() })
	if p.waitFor("is locked", 3*time.Second) {
		t.Fatalf("the vault locked before the terminal test: %q", p.text())
	}
	// gh 2.108 first asks about the expiring token: arrow keys through the
	// Mac's terminal pick "Continue without it".
	if !p.waitFor("How would you like to proceed?", 30*time.Second) {
		t.Fatalf("no interactive prompt:\n%q", p.text())
	}
	m.Write([]byte("\x1b[B"))
	time.Sleep(300 * time.Millisecond)
	m.Write([]byte("\r"))
	if p.waitFor("to open https://github.com/login/device in your browser", 45*time.Second) {
		// GitHub gave a device code: Enter makes gh call GH_BROWSER in the vault.
		m.Write([]byte("\r"))
		for i := 0; i < 100; i++ {
			if b, _ := os.ReadFile(urls); len(b) > 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		b, _ := os.ReadFile(urls)
		t.Logf("device flow: opened %q", strings.TrimSpace(string(b)))
		if !strings.HasPrefix(string(b), "https://github.com/login/device") {
			t.Errorf("URL not opened on the Mac: %q\n%s", b, p.text())
		}
	} else {
		t.Logf("no device code (offline?): %q", p.text())
	}
	m.Write([]byte{3}) // Ctrl-C
	code = p.exit()
	t.Logf("tty auth login: exit %d", code)
	if code == 0 {
		t.Errorf("Ctrl-C didn't stop gh:\n%s", p.text())
	}

	// The audit has every run, and no token.
	b, _ := os.ReadFile(filepath.Join(vault.Home(), "audit.log"))
	if strings.Contains(string(b), "QQQQ") || !strings.Contains(string(b), `"command":"gh auth status"`) || !strings.Contains(string(b), `"touch":"fresh"`) {
		t.Errorf("audit:\n%s", b)
	}

	// Locked: refused, and nothing runs on the Mac instead.
	s.do(request{Op: "lock", Vault: "x"})
	if _, e, code := run(nil, "--version"); code != 1 || !strings.Contains(e, `vault "x" is locked`) {
		t.Errorf("locked: %q %d", e, code)
	}
	_ = io.Discard
}
