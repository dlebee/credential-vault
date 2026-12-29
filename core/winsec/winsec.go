//go:build windows

// Package winsec makes and checks folders only the current Windows user can
// open. File modes do not carry that on Windows, so the app sets it on its
// own folder and everything inside inherits it.
package winsec

import (
	"bytes"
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

// CreateLike makes the new file path with the access rights of the file old:
// the same entries, and taking those of its folder only when old does. Nobody
// else can open it before it is closed.
func CreateLike(old, path string) (*os.File, error) {
	want, protected, err := accessList(old)
	if err != nil {
		return nil, err
	}
	try := func(more windows.SECURITY_INFORMATION) (*os.File, error) {
		f, err := CreatePrivate(path)
		if err != nil {
			return nil, err
		}
		err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|more, nil, nil, want, nil)
		var got *windows.ACL
		if err == nil {
			got, _, err = accessList(path)
		}
		if err == nil && !sameEntries(want, got) {
			err = errOtherRights
		}
		if err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return nil, fmt.Errorf("winsec: access list of %s: %w", path, err)
		}
		return f, nil
	}
	if !protected {
		f, err := try(windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
		if !errors.Is(err, errOtherRights) {
			return f, err
		}
		// A file that was moved here still has the entries of its old folder.
		// They stay, and none of this folder's come in: not even for a moment,
		// so this is another new file.
	}
	return try(windows.PROTECTED_DACL_SECURITY_INFORMATION)
}

var errOtherRights = errors.New("it did not take the rights of the old file")

// accessList is the access list of path, and whether it is kept from taking
// the entries of its folder.
func accessList(path string) (*windows.ACL, bool, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, false, fmt.Errorf("winsec: security of %s: %w", path, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, false, fmt.Errorf("winsec: access list of %s: %w", path, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		return nil, false, fmt.Errorf("winsec: access list of %s: %w", path, err)
	}
	return dacl, control&windows.SE_DACL_PROTECTED != 0, nil
}

// sameEntries compares two access lists, whether or not an entry came from
// the folder. A list that is not there lets everyone in; an empty one nobody.
func sameEntries(a, b *windows.ACL) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.AceCount != b.AceCount {
		return false
	}
	entry := func(l *windows.ACL, i uint32) []byte {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(l, i, &ace) != nil {
			return nil
		}
		raw := bytes.Clone(unsafe.Slice((*byte)(unsafe.Pointer(ace)), ace.Header.AceSize))
		raw[1] &^= windows.INHERITED_ACE // AceFlags
		return raw
	}
	for i := range uint32(a.AceCount) {
		if x := entry(a, i); x == nil || !bytes.Equal(x, entry(b, i)) {
			return false
		}
	}
	return true
}

// person is the user this thread acts as: the person, when a service works on
// their files with their rights.
func person() (*windows.SID, error) {
	me, err := windows.GetCurrentThreadEffectiveToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("winsec: current user: %w", err)
	}
	return me.User.Sid, nil
}

// personOnly is what a new file or folder is made with to be for the person,
// Administrators and SYSTEM only.
func personOnly(flags string) (*windows.SecurityAttributes, error) {
	me, err := person()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;%[1]s;FA;;;SY)(A;%[1]s;FA;;;BA)(A;%[1]s;FA;;;%[2]s)", flags, me))
	if err != nil {
		return nil, fmt.Errorf("winsec: descriptor: %w", err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa, nil
}

// CreatePrivate makes the new file path, for the person only from the start.
// Nobody else can open it before it is closed.
func CreatePrivate(path string) (*os.File, error) {
	sa, err := personOnly("")
	if err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// PersonDir makes the folder dir for the person only. One that is there must
// be so already: a folder that others could change, or a link, may hold what
// they put there, or lead elsewhere.
func PersonDir(dir string) error {
	sa, err := personOnly("OICI")
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	err = windows.CreateDirectory(p, sa)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return checkPersonDir(dir)
	}
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: dir, Err: err}
	}
	return nil
}

// ErrOpenDir means a folder is there that is not for the person only.
var ErrOpenDir = errors.New("others may have changed this folder")

func checkPersonDir(dir string) error {
	if err := checkPlainDir(dir); err != nil {
		return err
	}
	me, err := person()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("winsec: security of %s: %w", dir, err)
	}
	ours := func(sid *windows.SID) bool {
		return sid.Equals(me) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("winsec: owner of %s: %w", dir, err)
	}
	dacl, protected, err := accessList(dir)
	if err != nil {
		return err
	}
	if !ours(owner) || !protected || dacl == nil {
		return fmt.Errorf("%w: %s", ErrOpenDir, dir)
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("winsec: access list of %s: %w", dir, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !ours((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
			return fmt.Errorf("%w: %s", ErrOpenDir, dir)
		}
	}
	return nil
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
