//go:build darwin && cgo

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/dlebee/credential-vault/core/bridge"
)

// macOS's open-file limit for new processes (launchd's maxfiles). Apple's
// VM process inherits it: each vsock connection costs that process one
// file descriptor, and at the default soft limit of 256 it dies near 248
// connections. Vaults carry connections as streams over a few vsock
// connections, so this is headroom, not a requirement. Only VM processes
// started after a change get the new limit.
const (
	defaultMaxFiles     = 256
	recommendedMaxFiles = 10240
	maxFilesLabel       = "io.github.dlebee.credential-vault.maxfiles"
)

// LaunchdLimits implements bridge.FileLimiter with launchctl and, for the
// boot setting, a LaunchDaemon. Changes go through macOS's administrator
// prompt; the app never sees the password.
type LaunchdLimits struct {
	// Root is the app's data folder: it keeps the limit from before the
	// first change, and the LaunchDaemon file before it is installed.
	Root string
	// DaemonDir is where the LaunchDaemon goes (/Library/LaunchDaemons).
	DaemonDir string
	// read returns `launchctl limit maxfiles` output.
	read func() ([]byte, error)
	// admin runs a shell script as root through macOS's prompt.
	admin func(ctx context.Context, script, why string) error
}

// NewLaunchdLimits is the app's limiter for the real Mac.
func NewLaunchdLimits(root string) *LaunchdLimits {
	return &LaunchdLimits{
		Root:      root,
		DaemonDir: "/Library/LaunchDaemons",
		read:      func() ([]byte, error) { return exec.Command("/bin/launchctl", "limit", "maxfiles").Output() },
		admin:     adminScript,
	}
}

func (l *LaunchdLimits) daemonPath() string {
	return filepath.Join(l.DaemonDir, maxFilesLabel+".plist")
}

func (l *LaunchdLimits) previousPath() string {
	return filepath.Join(l.Root, "file-limit.json")
}

// State reads launchd's maxfiles and whether the boot setting is there.
func (l *LaunchdLimits) State() (bridge.FileLimitState, error) {
	st := bridge.FileLimitState{Recommended: recommendedMaxFiles, Default: defaultMaxFiles}
	out, err := l.read()
	if err != nil {
		return st, fmt.Errorf("read the open-file limit: %w", err)
	}
	soft, hard, err := parseMaxFiles(out)
	if err != nil {
		return st, err
	}
	st.Soft, st.Hard = soft, hard
	if _, err := os.Stat(l.daemonPath()); err == nil {
		st.Always = true
	}
	return st, nil
}

// parseMaxFiles reads "maxfiles    256            unlimited".
func parseMaxFiles(out []byte) (int, string, error) {
	f := strings.Fields(string(out))
	if len(f) < 3 || f[0] != "maxfiles" {
		return 0, "", fmt.Errorf("unexpected launchctl output %q", strings.TrimSpace(string(out)))
	}
	soft, err := strconv.Atoi(f[1])
	if err != nil {
		return 0, "", fmt.Errorf("unexpected soft limit %q", f[1])
	}
	return soft, f[2], nil
}

type previousLimit struct {
	Soft int `json:"soft"`
}

// Set raises the soft limit to n for processes started from now on. With
// always, a LaunchDaemon sets it again at every boot; without, any boot
// setting the app made is removed. The hard limit stays as it is.
func (l *LaunchdLimits) Set(ctx context.Context, n int, always bool) error {
	if n < bridge.MinFileLimit || n > bridge.MaxFileLimit {
		return fmt.Errorf("limit %d is out of range", n)
	}
	st, err := l.State()
	if err != nil {
		return err
	}
	if _, err := os.Stat(l.previousPath()); errors.Is(err, os.ErrNotExist) {
		raw, _ := json.Marshal(previousLimit{Soft: st.Soft})
		if err := os.WriteFile(l.previousPath(), raw, 0o600); err != nil {
			return err
		}
	}
	hard := st.Hard
	if hard == "" {
		hard = "unlimited"
	}
	script := fmt.Sprintf("/bin/launchctl limit maxfiles %d %s", n, limitWord(hard))
	if always {
		tmp := filepath.Join(l.Root, maxFilesLabel+".plist")
		if err := os.WriteFile(tmp, []byte(maxFilesPlist(n, hard)), 0o644); err != nil {
			return err
		}
		defer os.Remove(tmp)
		script += fmt.Sprintf(" && /usr/bin/install -m 644 -o root -g wheel %s %s", quoteArg(tmp), quoteArg(l.daemonPath()))
	} else if st.Always {
		script += " && /bin/rm -f " + quoteArg(l.daemonPath())
	}
	why := fmt.Sprintf("Credential Vault wants to raise macOS's open-file limit to %d for programs started from now on", n)
	if always {
		why += ", and at every restart"
	}
	return l.admin(ctx, script, why+".")
}

// Restore puts back the soft limit from before the app's first change
// (macOS's 256 if unknown) and removes the boot setting.
func (l *LaunchdLimits) Restore(ctx context.Context) error {
	st, err := l.State()
	if err != nil {
		return err
	}
	prev := defaultMaxFiles
	if raw, err := os.ReadFile(l.previousPath()); err == nil {
		var p previousLimit
		if json.Unmarshal(raw, &p) == nil && p.Soft > 0 {
			prev = p.Soft
		}
	}
	hard := st.Hard
	if hard == "" {
		hard = "unlimited"
	}
	script := fmt.Sprintf("/bin/launchctl limit maxfiles %d %s && /bin/rm -f %s", prev, limitWord(hard), quoteArg(l.daemonPath()))
	if err := l.admin(ctx, script, "Credential Vault wants to put macOS's open-file limit back to "+strconv.Itoa(prev)+"."); err != nil {
		return err
	}
	_ = os.Remove(l.previousPath())
	return nil
}

func maxFilesPlist(n int, hard string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + maxFilesLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/launchctl</string>
		<string>limit</string>
		<string>maxfiles</string>
		<string>` + strconv.Itoa(n) + `</string>
		<string>` + hard + `</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
`
}

// limitWord keeps a launchctl limit value to digits or "unlimited".
func limitWord(s string) string {
	if s == "unlimited" {
		return s
	}
	if _, err := strconv.Atoi(s); err == nil {
		return s
	}
	return "unlimited"
}

func quoteArg(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// adminScript runs script as root through macOS's administrator prompt.
func adminScript(ctx context.Context, script, why string) error {
	as := `do shell script "` + appleScriptEscape(script) + `" with administrator privileges with prompt "` + appleScriptEscape(why) + `"`
	out, err := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", as).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "-128") {
			return errors.New("cancelled")
		}
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("changing the open-file limit failed: %s", msg)
	}
	return nil
}

func appleScriptEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}
