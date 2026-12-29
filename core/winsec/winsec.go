//go:build windows

// Package winsec makes and checks folders only the current Windows user can
// open. File modes do not carry that on Windows, so the app sets it on its
// own folder and everything inside inherits it.
package winsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

// guest is the person a service works for, when the program is one.
var guest atomic.Pointer[windows.SID]

// SetGuest names the person this program works for when it runs under an
// account of its own. ShareDir then lets that person in, CheckPrivate accepts
// it, and Peer takes the person's programs for the app's own.
func SetGuest(sid *windows.SID) { guest.Store(sid) }

// Guest is who SetGuest named, or nil.
func Guest() *windows.SID { return guest.Load() }

// Peer reports whether sid is the user this program runs as, or its guest.
func Peer(sid *windows.SID) (bool, error) {
	if g := guest.Load(); g != nil && sid.Equals(g) {
		return true, nil
	}
	me, err := CurrentUser()
	return err == nil && sid.Equals(me), err
}

// CurrentUser is the SID of the user this process runs as.
func CurrentUser() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("winsec: current user: %w", err)
	}
	return tu.User.Sid, nil
}

// ProcessUser is the SID of the user process pid runs as.
func ProcessUser(pid uint32) (*windows.SID, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, fmt.Errorf("winsec: open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return nil, fmt.Errorf("winsec: token of process %d: %w", pid, err)
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("winsec: user of process %d: %w", pid, err)
	}
	return tu.User.Sid, nil
}

// MakePrivateDir makes dir (and its parents) and gives access to it only to
// the current user, Administrators and SYSTEM. What is made inside later
// inherits that.
func MakePrivateDir(dir string) error { return makeDir(dir, "") }

// Rights a guest can have in a shared folder. Neither lets it add, replace or
// remove anything there.
const (
	// Read is reading files and listing folders.
	Read = "(A;OICI;0x1200a9;;;%s)"
	// Connect is Read and opening sockets, which takes write access to them.
	Connect = "(A;CI;0x1200a9;;;%s)(A;OIIO;0x12019b;;;%[1]s)"
)

// ShareDir is MakePrivateDir, with rights (Read or Connect) for the guest when
// there is one.
func ShareDir(dir, rights string) error {
	g := guest.Load()
	if g == nil {
		return makeDir(dir, "")
	}
	return makeDir(dir, fmt.Sprintf(rights, g.String()))
}

// Hide takes the guest's rights off a file in a shared folder.
func Hide(path string) error {
	me, err := CurrentUser()
	if err != nil {
		return err
	}
	return protect(path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+me.String()+")")
}

// CopyAccess gives to the access rights of from: its own list, and whether it
// also takes those of its folder.
func CopyAccess(from, to string) error {
	sd, err := windows.GetNamedSecurityInfo(from, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("winsec: security of %s: %w", from, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("winsec: access list of %s: %w", from, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("winsec: access list of %s: %w", from, err)
	}
	what := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		what = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(to, windows.SE_FILE_OBJECT, what, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("winsec: access list of %s: %w", to, err)
	}
	return nil
}

// OwnerOnly gives access to a file, or a folder and what is in it, only to
// the user this thread acts as, Administrators and SYSTEM. That user is the
// person when a service works on their files with their rights.
func OwnerOnly(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	me, err := windows.GetCurrentThreadEffectiveToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("winsec: current user: %w", err)
	}
	inside := ""
	if info.IsDir() {
		inside = "OICI"
	}
	return protect(path, fmt.Sprintf("D:P(A;%[1]s;FA;;;SY)(A;%[1]s;FA;;;BA)(A;%[1]s;FA;;;%[2]s)", inside, me.User.Sid))
}

func makeDir(dir, more string) error {
	if !filepath.IsAbs(dir) {
		return errors.New("winsec: folder must be an absolute path")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkPlainDir(dir); err != nil {
		return err
	}
	me, err := CurrentUser()
	if err != nil {
		return err
	}
	if err := protect(dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+me.String()+")"+more); err != nil {
		return err
	}
	return CheckPrivate(dir)
}

// protect gives path the access list in sddl and nothing inherited.
func protect(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("winsec: descriptor: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("winsec: descriptor: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("winsec: protect %s: %w", path, err)
	}
	return nil
}

func checkPlainDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("winsec: %s is a link or not a folder", dir)
	}
	return nil
}

// CheckPrivate reports an error unless path is owned by the current user (or
// Administrators, the owner of what an elevated process makes) and grants
// access to nobody besides them, SYSTEM and the guest.
func CheckPrivate(path string) error {
	me, err := CurrentUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("winsec: security of %s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("winsec: owner of %s: %w", path, err)
	}
	if !owner.Equals(me) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return fmt.Errorf("winsec: %s is owned by someone else", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("winsec: access list of %s: %w", path, err)
	}
	if dacl == nil {
		return fmt.Errorf("winsec: %s is open to everyone", path)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("winsec: access list of %s: %w", path, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("winsec: %s has an access rule of an unknown kind", path)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if g := guest.Load(); g != nil && sid.Equals(g) {
			continue
		}
		if sid.Equals(me) || sid.IsWellKnown(windows.WinLocalSystemSid) ||
			sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
			sid.IsWellKnown(windows.WinCreatorOwnerSid) ||
			sid.IsWellKnown(windows.WinCreatorOwnerRightsSid) {
			continue
		}
		return fmt.Errorf("winsec: %s is open to %s", path, sid)
	}
	return nil
}
