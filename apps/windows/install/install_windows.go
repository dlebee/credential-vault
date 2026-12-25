//go:build windows

// Package install puts the app's service on the PC. Install and Remove need an
// administrator; they are the only steps that do, and Windows asks for one
// when the first vault is created.
package install

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/dlebee/credential-vault/apps/windows/place"
	"github.com/dlebee/credential-vault/apps/windows/whp"
)

// Files of the program, next to each other in one folder.
const (
	WindowExe  = "Credential Vault.exe"
	ServiceExe = "cv-service.exe"
	HelperExe  = "cv.exe"
	ImagesDir  = "images"
	UIDir      = "ui"
	PluginsDir = "dev-plugins" // development versions only
	VersionTxt = "version.txt"
)

// Layout is where one installation lives. The zero value is not useful; see
// Default. Tests use other names, so they never touch a real installation.
type Layout struct {
	Service string // the service's name
	Pipe    string // its well-known pipe
	Program string // program folder
	Data    string // data folder
	// StartMenu is the shortcut's name; empty makes none.
	StartMenu string

	envKey *envKey // tests: in place of the system's environment
}

// Default is the app's real installation.
func Default() Layout {
	return Layout{
		Service: "CredentialVault", Pipe: `\\.\pipe\credential-vault`,
		Program:   filepath.Join(place.Known(windows.FOLDERID_ProgramFiles, `C:\Program Files`), "Credential Vault"),
		Data:      place.Data(),
		StartMenu: "Credential Vault",
	}
}

// Account is the service's own account. It has no password and nobody can sign
// in with it.
func (l Layout) Account() string { return `NT SERVICE\` + l.Service }

// State says what is missing before a vault can be used.
type State struct {
	Installed bool   // the service is there
	Running   bool   // and running
	Version   string // of the installed program
	Hypervise bool   // Windows can run the vaults' VMs now
	Restarted bool   // Windows started again after the installation
}

// Ready reports whether vaults can be made and opened.
func (s State) Ready(version string) bool { return s.Installed && s.Hypervise && s.Version == version }

// Check looks, without changing anything and without an administrator.
func (l Layout) Check() State {
	s := State{Hypervise: whp.Available() == nil}
	if b, err := os.ReadFile(filepath.Join(l.Program, VersionTxt)); err == nil {
		s.Version = strings.TrimSpace(string(b))
	}
	if i, err := os.Stat(filepath.Join(l.Program, VersionTxt)); err == nil {
		s.Restarted = time.Now().Add(-windows.DurationSinceBoot()).After(i.ModTime())
	}
	h, err := l.open(windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return s
	}
	defer windows.CloseServiceHandle(h)
	s.Installed = true
	var st windows.SERVICE_STATUS
	if windows.QueryServiceStatus(h, &st) == nil {
		s.Running = st.CurrentState == windows.SERVICE_RUNNING
	}
	return s
}

func (l Layout) open(access uint32) (windows.Handle, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(m)
	n, err := windows.UTF16PtrFromString(l.Service)
	if err != nil {
		return 0, err
	}
	return windows.OpenService(m, n, access)
}

// Start starts the service if it is not running. Anybody signed in may.
func (l Layout) Start() error {
	h, err := l.open(windows.SERVICE_START | windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)
	if err := windows.StartService(h, 0, nil); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("start the service: %w", err)
	}
	for range 100 {
		var st windows.SERVICE_STATUS
		if err := windows.QueryServiceStatus(h, &st); err != nil {
			return err
		}
		switch st.CurrentState {
		case windows.SERVICE_RUNNING:
			return nil
		case windows.SERVICE_STOPPED:
			return errors.New("the service stopped again; see its log")
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("the service did not start in 10 s")
}

func setACL(name string, kind windows.SE_OBJECT_TYPE, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(name, kind, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// privileges is all the service's account may do beyond an ordinary one:
// pass through folders, and act as the person who called it, for the few files
// in their home folder that a vault's tools need.
var privileges = []string{"SeChangeNotifyPrivilege", "SeImpersonatePrivilege"}

// Install copies the program in from, makes the service and turns on Windows'
// virtual machine feature. restart says Windows must restart first. Vaults
// already on the PC stay.
func (l Layout) Install(from string) (restart bool, err error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return false, errors.New("installing needs an administrator")
	}
	for _, f := range []string{WindowExe, ServiceExe, HelperExe, VersionTxt, ImagesDir, UIDir} {
		if _, err := os.Stat(filepath.Join(from, f)); err != nil {
			return false, fmt.Errorf("this copy of the app is not complete: %w", err)
		}
	}
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	if err := l.drop(m); err != nil {
		return false, err
	}
	if err := l.copyProgram(from); err != nil {
		return false, err
	}
	if err := l.dropDev(); err != nil {
		return false, err
	}
	if err := l.refreshAz(); err != nil {
		return false, err
	}
	s, err := m.CreateService(l.Service, filepath.Join(l.Program, ServiceExe), mgr.Config{
		StartType: mgr.StartManual, ServiceStartName: l.Account(), DisplayName: "Credential Vault",
		Description: "Keeps your vaults apart from the other programs on this PC.",
		SidType:     windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, "service", l.Service)
	if err != nil {
		return false, fmt.Errorf("create the service: %w", err)
	}
	defer s.Close()
	var multi []uint16
	for _, p := range privileges {
		multi = append(multi, windows.StringToUTF16(p)...)
	}
	multi = append(multi, 0)
	info := struct{ p *uint16 }{&multi[0]}
	if err := windows.ChangeServiceConfig2(s.Handle, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&info))); err != nil {
		return false, fmt.Errorf("the service's rights: %w", err)
	}
	// People signed in to this PC may start it and look at it, not change it.
	if err := setACL(l.Service, windows.SE_SERVICE, "D:P(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPLORC;;;IU)"); err != nil {
		return false, fmt.Errorf("who may start the service: %w", err)
	}
	sid, _, _, err := windows.LookupSID("", l.Account())
	if err != nil {
		return false, fmt.Errorf("the service's account: %w", err)
	}
	if err := os.MkdirAll(l.Data, 0o700); err != nil {
		return false, err
	}
	// People may pass through to the few files and sockets a vault shares with
	// them, and see nothing on the way (0x100020: pass, wait). Folders
	// inside set their own lists.
	if err := setACL(l.Data, windows.SE_FILE_OBJECT, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+sid.String()+")(A;;0x100020;;;IU)"); err != nil {
		return false, fmt.Errorf("the data folder: %w", err)
	}
	if l.StartMenu != "" {
		if err := l.shortcut(); err != nil {
			return false, fmt.Errorf("the Start menu: %w", err)
		}
	}
	now := time.Now() // Check compares it with the last start of Windows
	if err := os.Chtimes(filepath.Join(l.Program, VersionTxt), now, now); err != nil {
		return false, err
	}
	if whp.Available() == nil {
		return false, nil
	}
	return true, enableVMs()
}

// enableVMs turns on Virtual Machine Platform. Every edition has it.
func enableVMs() error {
	c := exec.Command(filepath.Join(place.Known(windows.FOLDERID_System, `C:\Windows\System32`), "dism.exe"),
		"/online", "/enable-feature", "/featurename:VirtualMachinePlatform", "/all", "/norestart", "/quiet")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := c.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 3010 { // done, after a restart
		return nil
	}
	if err != nil {
		return fmt.Errorf("turn on Virtual Machine Platform: %w %.300s", err, out)
	}
	return nil
}

func (l Layout) copyProgram(from string) error {
	if a, b := filepath.Clean(from), filepath.Clean(l.Program); strings.EqualFold(a, b) {
		return setProgramACL(l.Program) // a repair from the installed copy
	}
	if err := os.MkdirAll(l.Program, 0o755); err != nil {
		return err
	}
	// Said out loud, not left to what the folder above hands down.
	if err := setProgramACL(l.Program); err != nil {
		return err
	}
	return filepath.WalkDir(from, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		to := filepath.Join(l.Program, rel)
		switch {
		case e.IsDir():
			return os.MkdirAll(to, 0o755)
		case !e.Type().IsRegular():
			return fmt.Errorf("%s is not a file", rel)
		}
		return replace(p, to)
	})
}

// dropDev takes away what only a development version carries, once a released
// one is in its place: the service uses the plugins and the throwaway browser
// it finds there.
func (l Layout) dropDev() error {
	v, err := os.ReadFile(filepath.Join(l.Program, VersionTxt))
	if err != nil {
		return err
	}
	if strings.HasPrefix(string(v), "dev") {
		return nil
	}
	return errors.Join(os.RemoveAll(filepath.Join(l.Program, PluginsDir)), os.RemoveAll(filepath.Join(l.Program, ImagesDir, "loginbox")))
}

func setProgramACL(dir string) error {
	if err := setACL(dir, windows.SE_FILE_OBJECT, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"); err != nil {
		return fmt.Errorf("the program folder: %w", err)
	}
	return nil
}

// replace copies a file over one that may be running: Windows lets a running
// program be renamed, not overwritten.
func replace(from, to string) error {
	if _, err := os.Lstat(to); err == nil {
		if err := os.Remove(to); err != nil {
			old := fmt.Sprintf("%s.old-%d", to, time.Now().UnixNano())
			if err := os.Rename(to, old); err != nil {
				return err
			}
			if p, err := windows.UTF16PtrFromString(old); err == nil {
				_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
			}
		}
	}
	r, err := os.Open(from)
	if err != nil {
		return err
	}
	defer r.Close()
	w, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, r)
	return errors.Join(err, w.Close())
}

func (l Layout) shortcutPath() string {
	return filepath.Join(place.Known(windows.FOLDERID_CommonPrograms, `C:\ProgramData\Microsoft\Windows\Start Menu\Programs`), l.StartMenu+".lnk")
}

func (l Layout) shortcut() error {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	script := "$s=(New-Object -ComObject WScript.Shell).CreateShortcut(" + q(l.shortcutPath()) + ");$s.TargetPath=" +
		q(filepath.Join(l.Program, WindowExe)) + ";$s.Save()"
	c := exec.Command(filepath.Join(place.Known(windows.FOLDERID_System, `C:\Windows\System32`), `WindowsPowerShell\v1.0\powershell.exe`),
		"-NoProfile", "-NonInteractive", "-Command", script)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%w %.300s", err, out)
	}
	return nil
}

// drop stops and deletes the service, if it is there.
func (l Layout) drop(m *mgr.Mgr) error {
	s, err := m.OpenService(l.Service)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	_, _ = s.Control(svc.Stop)
	for range 200 { // it locks every vault first
		if st, err := s.Query(); err != nil || st.State == svc.Stopped {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	err = s.Delete()
	_ = s.Close()
	for range 50 {
		t, e := m.OpenService(l.Service)
		if e != nil {
			break
		}
		_ = t.Close()
		time.Sleep(100 * time.Millisecond)
	}
	return err
}

// Remove takes the service and the program away. The vaults stay unless
// everything is true.
func (l Layout) Remove(everything bool) error {
	err := errors.Join(l.Leave(), os.RemoveAll(l.Program))
	if everything {
		err = errors.Join(err, os.RemoveAll(l.Data))
	}
	return err
}

// Leave takes away all that Install made except the program's own files, which
// Windows Installer removes when it put them there. The vaults stay.
func (l Layout) Leave() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if err := l.drop(m); err != nil {
		return err
	}
	if l.StartMenu != "" {
		_ = os.Remove(l.shortcutPath())
	}
	dropWrangler()
	err = errors.Join(l.dropAz(), os.RemoveAll(l.azDir()), os.RemoveAll(filepath.Join(l.Program, PluginsDir)))
	// What replace put aside. Windows deletes one still in use at its next start.
	_ = filepath.WalkDir(l.Program, func(p string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() && strings.Contains(e.Name(), ".old-") {
			_ = os.Remove(p)
		}
		return nil
	})
	return err
}
