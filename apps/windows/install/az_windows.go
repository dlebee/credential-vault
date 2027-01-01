//go:build windows

package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The app's az (cmd/cv/az_windows.go) must come before Azure CLI's, which is
// on the system PATH, and Windows reads that one before a person's own. So a
// folder that holds nothing but az.exe goes first there, the first time
// somebody turns on "Use this sign-in for az". It stays until the app is
// removed: other people at the PC may use it, and with their switch off it
// only starts their own az.

const (
	// AzArg is cv-service's command that does it, as an administrator.
	AzArg = "az-path"
	azDir = "bin"
	azExe = "az.exe"
	// maxPath is how long the system PATH may get. Windows cuts off or
	// ignores a longer one, which would break other programs.
	maxPath = 8000
)

type envKey struct {
	root registry.Key
	path string
}

var systemEnv = envKey{registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`}

func (l Layout) env() envKey {
	if l.envKey != nil {
		return *l.envKey
	}
	return systemEnv
}

func (l Layout) azDir() string { return filepath.Join(l.Program, azDir) }

// AzFirst reports whether the app's az is there and comes before any other on
// the system PATH.
func (l Layout) AzFirst() bool {
	if _, err := os.Stat(filepath.Join(l.azDir(), azExe)); err != nil {
		return false
	}
	k, err := registry.OpenKey(l.env().root, l.env().path, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	raw, _, err := k.GetStringValue("Path")
	return err == nil && azFirst(raw, l.azDir())
}

func azFirst(raw, dir string) bool {
	for _, d := range strings.Split(raw, ";") {
		if samePath(d, dir) {
			return true
		}
		d = expand(d)
		for _, n := range []string{"az.exe", "az.bat", "az.cmd"} {
			if _, err := os.Stat(filepath.Join(d, n)); d != "" && err == nil {
				return false
			}
		}
	}
	return false
}

func expand(s string) string {
	s = strings.Trim(strings.TrimSpace(s), `"`)
	if x, err := registry.ExpandString(s); err == nil {
		return x
	}
	return s
}

func samePath(entry, dir string) bool {
	e := expand(entry)
	return e != "" && strings.EqualFold(filepath.Clean(e), filepath.Clean(dir))
}

// without takes dir out of a PATH and leaves every other entry as it is
// written.
func without(raw, dir string) string {
	var keep []string
	for _, d := range strings.Split(raw, ";") {
		if !samePath(d, dir) {
			keep = append(keep, d)
		}
	}
	return strings.Join(keep, ";")
}

// AddAz puts the app's az first on the system PATH.
func (l Layout) AddAz() error {
	if err := l.copyAz(); err != nil {
		return err
	}
	return l.changePath(func(raw string) string {
		if azFirst(raw, l.azDir()) {
			return raw
		}
		if rest := without(raw, l.azDir()); rest != "" {
			return l.azDir() + ";" + rest
		}
		return l.azDir()
	})
}

func (l Layout) copyAz() error {
	// The folder has the program folder's list: only administrators write.
	if err := os.MkdirAll(l.azDir(), 0o755); err != nil {
		return err
	}
	return replace(filepath.Join(l.Program, HelperExe), filepath.Join(l.azDir(), azExe))
}

// refreshAz brings az.exe up to the installed version, where there is one.
func (l Layout) refreshAz() error {
	if _, err := os.Stat(filepath.Join(l.azDir(), azExe)); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return l.copyAz()
}

// dropAz takes the folder off the system PATH and turns everybody's switch
// off: without the program there is nothing left to switch.
func (l Layout) dropAz() error {
	for _, name := range []string{"az-on", filepath.Join("switches", "azure-cli", "*.json")} {
		marks, _ := filepath.Glob(filepath.Join(l.Data, "*", name))
		for _, m := range marks {
			_ = os.Remove(m)
		}
	}
	return l.changePath(func(raw string) string { return without(raw, l.azDir()) })
}

func (l Layout) changePath(f func(string) string) error {
	k, err := registry.OpenKey(l.env().root, l.env().path, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("the system PATH: %w", err)
	}
	defer k.Close()
	raw, kind, err := k.GetStringValue("Path")
	if err != nil {
		return fmt.Errorf("the system PATH: %w", err)
	}
	next := f(raw)
	if next == raw {
		return nil
	}
	if len(next) > maxPath && len(next) > len(raw) {
		return errors.New("the system PATH is too long to add to: remove entries you do not use")
	}
	set := k.SetExpandStringValue
	if kind == registry.SZ {
		set = k.SetStringValue
	}
	if err := set("Path", next); err != nil {
		return fmt.Errorf("the system PATH: %w", err)
	}
	announce()
	return nil
}

// announce tells running programs, so new terminals get the new PATH.
func announce() {
	const broadcast, settingChange, abortIfHung = 0xffff, 0x1a, 0x2
	what, err := windows.UTF16PtrFromString("Environment")
	if err != nil {
		return
	}
	var out uintptr
	_, _, _ = windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW").Call(
		broadcast, settingChange, 0, uintptr(unsafe.Pointer(what)), abortIfHung, 2000, uintptr(unsafe.Pointer(&out)))
}
