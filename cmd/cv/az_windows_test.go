//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/appsock"
)

// showArgs stands in for the person's az, or for the Python in Microsoft's.
const showArgs = `package main
import ("fmt"; "os"; "strings")
func main() {
	fmt.Printf("own az: %s\n%s\n", strings.Join(os.Args[1:], "|"), strings.Join(os.Environ(), "\n"))
	os.Exit(7)
}`

// azPC is a PC with the app's az first on PATH and the person's own after it.
type azPC struct {
	root, home, bin, own, show string
	path                       []string
}

func newAZPC(t *testing.T, vaults ...appsock.Vault) *azPC {
	t.Helper()
	m := &azPC{root: startFakeApp(t, &fakeApp{status: appsock.Status{Version: "test", Vaults: vaults}}),
		home: t.TempDir(), bin: t.TempDir(), own: t.TempDir()}
	src := filepath.Join(t.TempDir(), "main.go")
	put(t, src, showArgs)
	m.show = filepath.Join(filepath.Dir(src), "show.exe")
	for _, b := range [][2]string{{filepath.Join(m.bin, "az.exe"), "."}, {m.show, src}} {
		if out, err := exec.Command("go", "build", "-o", b[0], b[1]).CombinedOutput(); err != nil {
			t.Fatalf("build: %v\n%s", err, out)
		}
	}
	m.path = []string{m.bin, m.own}
	return m
}

func put(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
}

func (m *azPC) copyShow(t *testing.T, to string) {
	t.Helper()
	b, err := os.ReadFile(m.show)
	if err != nil {
		t.Fatal(err)
	}
	put(t, to, string(b))
}

func (m *azPC) export(t *testing.T, vault string, files map[string]string) {
	t.Helper()
	all := map[string]string{"proxy": "http://127.0.0.1:41020\n", "ca.pem": "ca", "azureProfile.json": "profile of " + vault, "msal_token_cache.json": "cache"}
	for k, v := range files {
		all[k] = v
	}
	for k, v := range all {
		put(t, filepath.Join(azExports(m.root, vault), k), v)
	}
}

func (m *azPC) az(t *testing.T, extra []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(filepath.Join(m.bin, "az.exe"), args...)
	// "Path", as Windows writes it.
	cmd.Env = append([]string{"USERPROFILE=" + m.home, "CV_HOME=" + m.root, "SystemRoot=" + os.Getenv("SystemRoot"),
		"Path=" + strings.Join(m.path, ";")}, extra...)
	done := time.AfterFunc(30*time.Second, func() { _ = cmd.Process.Kill() })
	defer done.Stop()
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

const microsofts = "@IF EXIST \"%~dp0\\..\\python.exe\" (\r\n  SET AZ_INSTALLER=MSI\r\n  \"%~dp0\\..\\python.exe\" -IBm azure.cli %*\r\n) ELSE (\r\n  exit /b 1\r\n)\r\n"

func TestAZOnWindows(t *testing.T) {
	v := func(n, s string) appsock.Vault { return appsock.Vault{Name: n, State: s} }
	m := newAZPC(t, v("dev", "open"), v("prod", "open"), v("old", "locked"))
	if out, code := m.az(t, nil, "version"); code != 1 || !strings.Contains(out, "winget install") {
		t.Fatalf("no az: %d\n%s", code, out)
	}
	// Microsoft's az.cmd: its Python is started, with every argument whole.
	ms := t.TempDir()
	put(t, filepath.Join(ms, "wbin", "az.cmd"), microsofts)
	m.copyShow(t, filepath.Join(ms, "python.exe"))
	// A second copy of ours further on, as another version would leave it.
	m.path = []string{m.bin, m.own, m.bin, filepath.Join(ms, "wbin")}
	odd := `[?name=='a b' && x>"1"].{n:%PATH%}`
	own := "own az: -IBm|azure.cli|group|list|--query|" + odd + "\n"
	out, code := m.az(t, nil, "group", "list", "--query", odd)
	if code != 7 || !strings.Contains(out, own) || !strings.Contains(out, "AZ_INSTALLER=MSI") || strings.Contains(out, "AZURE_CONFIG_DIR=") {
		t.Fatalf("own az: %d\n%s", code, out)
	}
	if strings.Contains(out, m.bin) {
		t.Fatalf("our folder is still on PATH:\n%s", out)
	}

	m.export(t, "old", nil)
	m.export(t, "dev", nil)
	put(t, filepath.Join(m.home, ".azure", "config"), "[core]\r\noutput = table\r\nenable_broker_on_windows = true\r\n")
	out, code = m.az(t, []string{"https_proxy=http://elsewhere", "No_Proxy=*"}, "group", "list", "--query", odd)
	dir := filepath.Join(m.home, "AppData", "Local", "Credential Vault", "az", "dev")
	if code != 7 || !strings.Contains(out, own) || strings.Contains(out, "elsewhere") || strings.Contains(strings.ToLower(out), "no_proxy=") {
		t.Fatalf("one open vault: %d\n%s", code, out)
	}
	for _, want := range []string{"AZURE_CONFIG_DIR=" + dir, "AZURE_EXTENSION_DIR=" + filepath.Join(m.home, ".azure", "cliextensions"),
		"REQUESTS_CA_BUNDLE=" + filepath.Join(azExports(m.root, "dev"), "ca.pem")} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("az did not get %s", want)
		}
	}
	if !strings.Contains(strings.ToLower(out), "https_proxy=http://127.0.0.1:41020\n") {
		t.Errorf("no proxy:\n%s", out)
	}
	cfg, _ := os.ReadFile(filepath.Join(dir, "config"))
	if s := string(cfg); !strings.Contains(s, "output = table") || !strings.Contains(s, "enable_broker_on_windows = false") || strings.Contains(s, "= true") {
		t.Errorf("config:\n%s", s)
	}

	if out, code := m.az(t, nil, "login"); code != 1 || !strings.Contains(out, "Azure CLI tab") {
		t.Errorf("login: %d\n%s", code, out)
	}
	if out, code := m.az(t, []string{"CV_VAULT=old"}, "version"); code != 1 || !strings.Contains(out, "vault old is locked") {
		t.Errorf("locked: %d\n%s", code, out)
	}
	m.export(t, "prod", nil)
	if out, code := m.az(t, nil, "version"); code != 1 || !strings.Contains(out, `$env:CV_VAULT="dev"; az`) {
		t.Errorf("two open: %d\n%s", code, out)
	}
	if out, code := m.az(t, []string{"cv_vault=prod"}, "version"); code != 7 || !strings.Contains(out, filepath.Join("az", "prod")) {
		t.Errorf("named: %d\n%s", code, out)
	}
	// Several at once all find a whole folder.
	m.export(t, "prod", map[string]string{"azureProfile.json": "newer"})
	fails := make(chan string, 8)
	for range cap(fails) {
		go func() {
			out, code := m.az(t, []string{"CV_VAULT=prod"}, "version")
			if code == 7 {
				out = ""
			}
			fails <- out
		}()
	}
	for range cap(fails) {
		if out := <-fails; out != "" {
			t.Errorf("at once: %s", out)
		}
	}
}

// Another az.exe is started as it is; another batch file only with arguments
// cmd.exe cannot take for commands.
func TestAZOtherKinds(t *testing.T) {
	m := newAZPC(t)
	put(t, filepath.Join(m.own, "az.bat"), "@echo batch %*\r\n@exit /b 5\r\n")
	if out, code := m.az(t, nil, "group", "list", "-n", "a b"); code != 5 || !strings.Contains(out, `batch group list -n "a b"`) {
		t.Errorf("batch: %d\n%s", code, out)
	}
	if out, code := m.az(t, nil, "group", "x&echo gotcha"); code != 126 || strings.Contains(out, "\ngotcha") {
		t.Errorf("batch with &: %d\n%s", code, out)
	}
	m.copyShow(t, filepath.Join(m.own, "az.exe"))
	if out, code := m.az(t, nil, "x&y"); code != 7 || !strings.Contains(out, "own az: x&y\n") {
		t.Errorf("exe: %d\n%s", code, out)
	}
}
