//go:build windows

// Command credential-vault is the app's window, tray icon and prompts. It
// holds no secret for longer than a prompt: the vaults are in the service
// (cv-service), which this program only draws.
package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/dlebee/credential-vault/apps/windows/host"
	"github.com/dlebee/credential-vault/apps/windows/install"
	"github.com/dlebee/credential-vault/apps/windows/keys"
	"github.com/dlebee/credential-vault/apps/windows/link"
	"github.com/dlebee/credential-vault/apps/windows/prompt"
	"github.com/dlebee/credential-vault/apps/windows/webauthn"
)

// hiddenArg starts with the tray and the buddy only, as at sign-in.
const hiddenArg = "-hidden"

// setup is what tests replace (dev_fakes.go); the app uses real.
type setup struct {
	layout  install.Layout
	version string
	dir     string // this program's folder
	check   func(net.Conn) error
	keys    keys.Desk
	prompts host.Prompts
	profile string   // WebView2's folder
	browser []string // more arguments for WebView2
	manage  bool     // install, start and run at sign-in
}

func (u *ui) dark() bool { return u.darkNow.Load() }

func real(u *ui) (setup, error) {
	exe, err := os.Executable()
	if err != nil {
		return setup{}, err
	}
	dir := filepath.Dir(exe)
	v, err := os.ReadFile(filepath.Join(dir, install.VersionTxt))
	if err != nil {
		return setup{}, fmt.Errorf("this copy of the app is not complete: %w", err)
	}
	l := install.Default()
	home, err := os.UserHomeDir()
	if err != nil {
		return setup{}, err
	}
	return setup{layout: l, version: strings.TrimSpace(string(v)), dir: dir, check: link.FromService(l.Service),
		keys: testKeys(&webauthn.Desk{Owner: u.owner}), prompts: &prompt.Windows{Dark: u.dark, Icon: mcpbIcon},
		profile: filepath.Join(home, "AppData", "Local", "Credential Vault"), manage: true}, nil
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	clearEnv()
	// Only files Windows itself protects are loaded as libraries.
	_ = windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	keepOut()
	waitFor(os.Args[1:])
	u := &ui{hidden: slices.Contains(os.Args[1:], hiddenArg)}
	s, err := configure(u)
	if err == nil {
		err = u.run(s)
	}
	if err != nil {
		text, _ := windows.UTF16PtrFromString(err.Error())
		title, _ := windows.UTF16PtrFromString("Credential Vault")
		_, _ = windows.MessageBox(0, text, title, windows.MB_ICONERROR)
		os.Exit(1)
	}
}

// waitFor waits for the copy that installed this one to end ("-after <pid>").
func waitFor(args []string) {
	if len(args) != 2 || args[0] != "-after" {
		return
	}
	pid, err := strconv.ParseUint(args[1], 10, 32)
	if err != nil {
		return
	}
	if h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid)); err == nil {
		_, _ = windows.WaitForSingleObject(h, 20_000)
		_ = windows.CloseHandle(h)
	}
}

// keepOut stops the person's other programs from opening this one to read or
// change its memory. They can still draw over it and send it clicks, which is
// why every approval comes from Windows Hello or a key.
func keepOut() {
	// OW is the owner: without it, Windows lets an owner change the list.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;0x101400;;;OW)(A;;GA;;;SY)(A;;0x101400;;;BA)")
	if err != nil {
		return
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return
	}
	if err := windows.SetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		log.Printf("process access: %v", err)
	}
}
