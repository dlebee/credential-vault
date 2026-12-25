//go:build windows

// Package place says where the installed app keeps things.
package place

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Known asks Windows, not the environment, which the person's other programs
// can change.
func Known(id *windows.KNOWNFOLDERID, otherwise string) string {
	if p, err := windows.KnownFolderPath(id, 0); err == nil {
		return p
	}
	return otherwise
}

// Data is the service's data folder, with one folder in it for each person.
func Data() string {
	return filepath.Join(Known(windows.FOLDERID_ProgramData, `C:\ProgramData`), "CredentialVault")
}

// Person is a person's folder in data. Socket paths have a short limit, so the
// name is a digest.
func Person(data, sid string) string {
	d := sha256.Sum256([]byte(sid))
	return filepath.Join(data, hex.EncodeToString(d[:6]))
}

// Mine is the folder of the person running this program.
func Mine() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return Person(Data(), u.User.Sid.String()), nil
}
