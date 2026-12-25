//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"
)

// On Windows az.exe is a copy of this program in a folder of its own, first on
// the system PATH (apps/windows/install). Everybody at the PC starts it; the
// switch in the Azure CLI tab decides whether their vaults serve it.

const (
	azInstall = "winget install Microsoft.AzureCLI"
	azHomeEnv = "USERPROFILE"
	// Without this az asks Windows for a token, past the vault's proxy.
	azCoreMore = "enable_broker_on_windows = false\n"
)

func isAZ(string) bool {
	exe, err := os.Executable()
	return err == nil && strings.EqualFold(filepath.Base(exe), "az.exe")
}

func azNaming(vault string) string {
	return `$env:` + azVaultEnv + `="` + vault + `"; az …`
}

func sameEnv(a, b string) bool { return strings.EqualFold(a, b) }

// azFolder is in the person's own AppData: az writes there, and only the
// service may write in its folder. core/engine removes it with the switch.
func azFolder(_, home, vault string) string {
	return filepath.Join(home, "AppData", "Local", "Credential Vault", "az", vault)
}

// azReplace tries a little longer: Windows refuses while another az reads to.
func azReplace(from, to string) (err error) {
	for range 40 {
		if err = os.Rename(from, to); err == nil {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return err
}

func azPlace(string, string) (self, root string, err error) {
	if self, err = os.Executable(); err != nil {
		return "", "", err
	}
	root, err = rootDir()
	return self, root, err
}

// azIn returns the az in dir, or "" when it has none. back says it is this
// program, or another copy of it that would come back here.
func azIn(dir, self string) (file string, back bool) {
	if !filepath.IsAbs(dir) {
		return "", false
	}
	me, err := os.Stat(self)
	if err != nil {
		return "", false
	}
	for _, ext := range []string{".exe", ".bat", ".cmd"} { // as PATHEXT has them
		file := filepath.Join(dir, "az"+ext)
		fi, err := os.Stat(file)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		return file, os.SameFile(fi, me)
	}
	return "", false
}

// azCommand is how to start the az at path. Microsoft's az.cmd only starts the
// Python next to it; starting that directly keeps cmd.exe, which reads
// arguments in a way of its own, out of it.
func azCommand(run azRun, args []string) (*exec.Cmd, error) {
	env := run.env
	bin := run.path
	if ext := strings.ToLower(filepath.Ext(bin)); ext != ".exe" {
		python := filepath.Join(filepath.Dir(filepath.Dir(bin)), "python.exe")
		if raw, err := os.ReadFile(bin); err == nil && strings.Contains(string(raw), `"%~dp0\..\python.exe" -IBm azure.cli %*`) {
			if _, err := os.Stat(python); err == nil {
				if strings.Contains(string(raw), "AZ_INSTALLER=MSI") {
					env = setEnv(env, "AZ_INSTALLER", "MSI")
				}
				c := exec.Command(python, append([]string{"-IBm", "azure.cli"}, args...)...)
				c.Env = env
				return c, nil
			}
		}
		for _, a := range args {
			if strings.ContainsAny(a, "%!^&|<>\"\r\n") {
				return nil, errors.New("this az is a batch file, which cannot take an argument with any of % ! ^ & | < > \". Install Microsoft's: " + azInstall)
			}
		}
	}
	c := exec.Command(bin, args...)
	c.Env = env
	return c, nil
}

func execAZ(run azRun, args []string) (int, error) {
	c, err := azCommand(run, args)
	if err != nil {
		return 0, err
	}
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	// Ctrl+C goes to every program in the console: az decides what it means.
	signal.Notify(make(chan os.Signal, 1), os.Interrupt)
	err = c.Run()
	var ended *exec.ExitError
	if errors.As(err, &ended) {
		return ended.ExitCode(), nil
	}
	return 0, err
}
